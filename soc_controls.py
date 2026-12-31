"""
MCP-Sentinel v2.1 — SOC Blue-Team Controls (Rate Limiter + SIEM Alert Engine)

Simple, deterministic, explainable controls designed for SOC workflows:
  1. RateLimiter       — Sliding-window per-agent request cap (stops runaway loops / floods).
  2. SiemAlertEngine   — Emits Splunk / Microsoft Sentinel / Wazuh-style JSONL alerts
                         with severity, rule_id, MITRE ATT&CK/ATLAS tags, and secret-free fields.
  3. Block Correlation — Escalates repeated violations from the same agent into a single
                         HIGH-severity correlation alert (MCP-008), just like a SIEM rule.

Note: Deterministic rule-based alerting (no opaque ML / "AI anomaly" black box).
Every alert threshold is readable, testable, and easy to tune in a real SOC.
"""

import json
import time
from collections import deque
from datetime import datetime, timezone
from pathlib import Path

from hardening import append_chained_entry

# Deterministic mapping from gateway block reason -> SIEM metadata
ALERT_RULES = {
    "invalid_token": {
        "rule_id": "MCP-010",
        "rule_name": "Invalid or Forged Agent Token",
        "severity": "CRITICAL",
        "category": "Authentication",
        "mitre_ref": "T1550 (Use Alternate Auth Material)",
    },
    "unknown_agent": {
        "rule_id": "MCP-002",
        "rule_name": "Unregistered Agent Access Attempt",
        "severity": "HIGH",
        "category": "Identity",
        "mitre_ref": "T1078 (Valid Accounts)",
    },
    "allowlist_denied": {
        "rule_id": "MCP-001",
        "rule_name": "Disallowed Tool Invocation",
        "severity": "MEDIUM",
        "category": "Policy",
        "mitre_ref": "T1059 (Command and Scripting)",
    },
    "rbac_denied": {
        "rule_id": "MCP-003",
        "rule_name": "RBAC Privilege Escalation Attempt",
        "severity": "HIGH",
        "category": "Access Control",
        "mitre_ref": "T1078 / Least-Privilege Violation",
    },
    "code_hash_mismatch": {
        "rule_id": "MCP-004",
        "rule_name": "MCP Server File Integrity Tamper",
        "severity": "CRITICAL",
        "category": "Integrity",
        "mitre_ref": "T1195 (Supply Chain Compromise)",
    },
    "metadata_hash_mismatch": {
        "rule_id": "MCP-005",
        "rule_name": "Tool-Definition Metadata Drift / Rug-Pull Risk",
        "severity": "CRITICAL",
        "category": "Integrity",
        "mitre_ref": "T1195 / MCP Rug-Pull",
    },
    "cross_tenant_denied": {
        "rule_id": "MCP-006",
        "rule_name": "Cross-Tenant Data Access Attempt",
        "severity": "HIGH",
        "category": "Data Isolation",
        "mitre_ref": "T1530 (Data Access Violation)",
    },
    "rate_limit_exceeded": {
        "rule_id": "MCP-007",
        "rule_name": "Agent Rate Limit Exceeded",
        "severity": "MEDIUM",
        "category": "Availability / Abuse",
        "mitre_ref": "T1499 (Endpoint DoS / Loop)",
    },
    "repeated_violations": {
        "rule_id": "MCP-008",
        "rule_name": "Repeated Policy Violations (Possible Enumeration)",
        "severity": "HIGH",
        "category": "Correlation",
        "mitre_ref": "T1087 / Repeated Authz Failure",
    },
    "order_not_found": {
        "rule_id": "MCP-009",
        "rule_name": "Invalid Order Identifier Requested",
        "severity": "LOW",
        "category": "Discovery",
        "mitre_ref": "T1083 (Resource Discovery)",
    },
}


class RateLimiter:
    """In-memory sliding-window rate limiter keyed by trusted agent_id."""

    def __init__(self, max_requests: int = 10, window_seconds: float = 60.0):
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._hits: dict[str, deque[float]] = {}

    def allow(self, agent_id: str, now: float = None) -> tuple[bool, int]:
        """Check & record a request. Returns (is_allowed, current_window_count)."""
        ts = time.monotonic() if now is None else now
        bucket = self._hits.setdefault(agent_id, deque())
        cutoff = ts - self.window_seconds
        while bucket and bucket[0] <= cutoff:
            bucket.popleft()
        if len(bucket) >= self.max_requests:
            return False, len(bucket)
        bucket.append(ts)
        return True, len(bucket)


class SiemAlertEngine:
    """Writes secret-free SIEM JSONL alerts and correlates repeated blocks."""

    def __init__(
        self,
        alert_file: Path = None,
        correlation_threshold: int = 3,
        correlation_window_seconds: float = 60.0,
    ):
        self.alert_file = Path(alert_file) if alert_file else Path(__file__).with_name("siem_alerts.jsonl")
        self.correlation_threshold = correlation_threshold
        self.correlation_window_seconds = correlation_window_seconds
        self._counter = 0
        self._block_hits: dict[str, deque[float]] = {}
        self._escalated: set[str] = set()

    def _next_id(self) -> str:
        self._counter += 1
        return f"ALT-{self._counter:04d}"

    def _write_alert(self, payload: dict) -> dict:
        return append_chained_entry(self.alert_file, payload)

    def emit(
        self,
        rule_key: str,
        agent_id: str,
        tenant: str,
        role: str,
        tool_name: str,
        reason: str,
        now: float = None,
    ) -> list[dict]:
        """Emit a SIEM alert for a blocked event + optional correlation alert."""
        rule = ALERT_RULES.get(rule_key, {
            "rule_id": "MCP-000",
            "rule_name": "Security Policy Block",
            "severity": "MEDIUM",
            "category": "Policy",
            "mitre_ref": "Unmapped",
        })
        ts_iso = datetime.now(timezone.utc).isoformat(timespec="seconds")
        alert = {
            "alert_id": self._next_id(),
            "timestamp": ts_iso,
            "severity": rule["severity"],
            "rule_id": rule["rule_id"],
            "rule_name": rule["rule_name"],
            "category": rule["category"],
            "agent_id": agent_id,
            "tenant": tenant,
            "role": role,
            "tool": tool_name,
            "action_taken": "BLOCKED_PRE_EXECUTION",
            "tool_executed": False,
            "mitre_ref": rule["mitre_ref"],
            "reason": reason,
        }
        emitted = [self._write_alert(alert)]

        # Simple SIEM correlation rule: >= N blocks from same agent within window
        mono = time.monotonic() if now is None else now
        bucket = self._block_hits.setdefault(agent_id, deque())
        cutoff = mono - self.correlation_window_seconds
        while bucket and bucket[0] <= cutoff:
            bucket.popleft()
            if agent_id in self._escalated and len(bucket) < self.correlation_threshold:
                self._escalated.discard(agent_id)
        bucket.append(mono)

        if len(bucket) >= self.correlation_threshold and agent_id not in self._escalated:
            self._escalated.add(agent_id)
            corr_rule = ALERT_RULES["repeated_violations"]
            corr_alert = {
                "alert_id": self._next_id(),
                "timestamp": ts_iso,
                "severity": corr_rule["severity"],
                "rule_id": corr_rule["rule_id"],
                "rule_name": corr_rule["rule_name"],
                "category": corr_rule["category"],
                "agent_id": agent_id,
                "tenant": tenant,
                "role": role,
                "tool": tool_name,
                "action_taken": "ALERT_ESCALATED",
                "tool_executed": False,
                "mitre_ref": corr_rule["mitre_ref"],
                "reason": (
                    f"Agent '{agent_id}' triggered {len(bucket)} blocked requests "
                    f"within {int(self.correlation_window_seconds)}s — SOC triage recommended"
                ),
            }
            emitted.append(self._write_alert(corr_alert))

        return emitted
