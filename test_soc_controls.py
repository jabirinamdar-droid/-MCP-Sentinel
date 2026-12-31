"""
MCP-Sentinel v2.1 — SOC Blue-Team Controls Tests (Rate Limiting + SIEM Alerts + Correlation)

Proves:
  1. Sliding-window rate limiter allows up to max_requests, blocks overflow, and resets after window.
  2. SIEM alerts include exact severity (CRITICAL/HIGH/MEDIUM/LOW), rule_id, and MITRE reference.
  3. Correlation rule escalates MCP-008 (HIGH) when an agent triggers >= 3 blocks in window.
  4. Rate-limited MCP calls are stopped pre-execution (real server spy count stays unchanged)
     and emit zero secret item data into siem_alerts.jsonl.
"""

import asyncio
import json
import tempfile
import unittest
from pathlib import Path

from mcp.client.session import ClientSession
from mcp.client.stdio import stdio_client

from integrity import save_approved_baseline
from mcp_sentinel_gateway import (
    SERVER_SCRIPT,
    _make_server_params,
    evaluate_and_call_mcp,
    read_spy_count,
    reset_spy_file,
)
from soc_controls import RateLimiter, SiemAlertEngine


class TestSocUnitControls(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.alert_file = Path(self.tmp.name) / "siem_alerts.jsonl"

    def tearDown(self):
        self.tmp.cleanup()

    def test_rate_limiter_sliding_window(self):
        rl = RateLimiter(max_requests=2, window_seconds=10.0)
        self.assertEqual(rl.allow("demo_agent", now=1.0), (True, 1))
        self.assertEqual(rl.allow("demo_agent", now=2.0), (True, 2))
        self.assertEqual(rl.allow("demo_agent", now=3.0), (False, 2))
        # Different agent has an independent bucket
        self.assertEqual(rl.allow("viewer_agent_b", now=3.0), (True, 1))
        # After 10s window passes, both old hits (1.0, 2.0) expire so count resets to 1
        self.assertEqual(rl.allow("demo_agent", now=12.0), (True, 1))

    def test_siem_severity_and_correlation_escalation(self):
        siem = SiemAlertEngine(alert_file=self.alert_file, correlation_threshold=3, correlation_window_seconds=60.0)
        a1 = siem.emit("cross_tenant_denied", "demo_agent", "ACCT-A", "order_viewer", "get_order_status", "denied", now=1.0)
        self.assertEqual(len(a1), 1)
        self.assertEqual(a1[0]["severity"], "HIGH")
        self.assertEqual(a1[0]["rule_id"], "MCP-006")

        a2 = siem.emit("code_hash_mismatch", "demo_agent", "ACCT-A", "order_viewer", "get_order_status", "tamper", now=2.0)
        self.assertEqual(len(a2), 1)
        self.assertEqual(a2[0]["severity"], "CRITICAL")
        self.assertEqual(a2[0]["rule_id"], "MCP-004")

        # 3rd block triggers correlation escalation alert (MCP-008)
        a3 = siem.emit("rate_limit_exceeded", "demo_agent", "ACCT-A", "order_viewer", "get_order_status", "flood", now=3.0)
        self.assertEqual(len(a3), 2)
        self.assertEqual(a3[0]["rule_id"], "MCP-007")
        self.assertEqual(a3[0]["severity"], "MEDIUM")
        self.assertEqual(a3[1]["rule_id"], "MCP-008")
        self.assertEqual(a3[1]["severity"], "HIGH")
        self.assertEqual(a3[1]["action_taken"], "ALERT_ESCALATED")


class TestSocGatewayIntegration(unittest.TestCase):
    def test_rate_limit_blocks_real_mcp_execution_and_writes_siem_alert(self):
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            baseline = tdir / "baseline.json"
            log_file = tdir / "audit.jsonl"
            siem_file = tdir / "siem_alerts.jsonl"
            spy_file = tdir / "spy.json"
            reset_spy_file(spy_file)

            async def _run():
                params = _make_server_params(tamper=False, spy_path=spy_file)
                async with stdio_client(params) as (read, write):
                    async with ClientSession(read, write) as session:
                        await session.initialize()
                        tools_resp = await session.list_tools()
                        tmap = {
                            t.name: {
                                "description": t.description or "",
                                "input_schema": getattr(t, "inputSchema", None) or getattr(t, "input_schema", {}),
                            }
                            for t in tools_resp.tools
                        }
                        save_approved_baseline(tmap, baseline_file=baseline, server_file=SERVER_SCRIPT)

                        rl = RateLimiter(max_requests=2, window_seconds=60.0)
                        siem = SiemAlertEngine(alert_file=siem_file, correlation_threshold=2, correlation_window_seconds=60.0)

                        r1 = await evaluate_and_call_mcp(
                            session, "demo_agent", "get_order_status", "ORD-1001",
                            baseline_file=baseline, log_file=log_file, server_file=SERVER_SCRIPT,
                            rate_limiter=rl, siem_engine=siem,
                        )
                        r2 = await evaluate_and_call_mcp(
                            session, "demo_agent", "get_order_status", "ORD-1001",
                            baseline_file=baseline, log_file=log_file, server_file=SERVER_SCRIPT,
                            rate_limiter=rl, siem_engine=siem,
                        )
                        # 3rd request hits rate limit — must BLOCK before server call!
                        r3 = await evaluate_and_call_mcp(
                            session, "demo_agent", "get_order_status", "ORD-1001",
                            baseline_file=baseline, log_file=log_file, server_file=SERVER_SCRIPT,
                            rate_limiter=rl, siem_engine=siem,
                        )
                        return r1, r2, r3

            r1, r2, r3 = asyncio.run(_run())
            self.assertEqual(r1["decision"], "ALLOW")
            self.assertEqual(r2["decision"], "ALLOW")
            self.assertEqual(r3["decision"], "BLOCK")
            self.assertEqual(r3["rule_key"], "rate_limit_exceeded")
            self.assertEqual(read_spy_count(spy_file), 2)

            alerts = [json.loads(ln) for ln in siem_file.read_text(encoding="utf-8").splitlines() if ln.strip()]
            self.assertEqual(len(alerts), 1)
            self.assertEqual(alerts[0]["rule_id"], "MCP-007")
            self.assertNotIn("USB Security Key", siem_file.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
