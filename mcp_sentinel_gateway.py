"""
MCP-Sentinel v3.0 (Hardened SOC Edition) — Multi-Tenant RBAC, Integrity, Token Auth & SIEM

Upgrades added in v3.0 (fixing 4 real v2.1 architectural weaknesses):
  1. External policy.json      (no hardcoded agents/roles/limits; fail-closed loader)
  2. HMAC-SHA256 Token Auth    (constant-time signature + expiry check before trusting agent_id)
  3. PersistentRateLimiter     (SQLite sliding window — survives gateway restarts!)
  4. Tamper-Evident Log Chain  (SHA-256 prev_hash -> entry_hash on audit + SIEM logs; --verify-logs)

7 deterministic checks performed BEFORE forwarding any tool call to the MCP server:
  1. Agent Auth Token Check       (HMAC-SHA256 when token enforcement is enabled)
  2. Trusted Agent Identity       (from external policy.json; ignores claimed_account / role)
  3. Persistent Rate Limiter      (SQLite per-agent sliding-window cap)
  4. Role-Based Access Control    (policy.json ROLE_PERMISSIONS, deny-by-default)
  5. Live Server Code Integrity   (SHA-256 of local mcp_order_server.py vs approved_baseline.json)
  6. Tool-Definition Integrity    (canonical JSON SHA-256 of name + description + input_schema)
  7. Multi-Tenant Order Ownership (agent's trusted tenant must match order owner)
"""

import argparse
import asyncio
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from mcp.client.session import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client

from hardening import (
    DEFAULT_POLICY_FILE,
    PersistentRateLimiter,
    append_chained_entry,
    get_demo_signing_secret,
    issue_agent_token,
    load_policy,
    verify_agent_token,
    verify_log_chain,
)
from integrity import (
    DEFAULT_BASELINE_FILE,
    diff_baseline,
    save_approved_baseline,
    verify_server_file_integrity,
    verify_tool_definition,
)
from soc_controls import RateLimiter, SiemAlertEngine

BASE_DIR = Path(__file__).resolve().parent
SERVER_SCRIPT = BASE_DIR / "mcp_order_server.py"
DEFAULT_AUDIT_LOG = BASE_DIR / "mcp_audit_log.jsonl"
DEFAULT_SIEM_LOG = BASE_DIR / "siem_alerts.jsonl"
DEFAULT_SPY_FILE = BASE_DIR / "server_invocations.json"
DEFAULT_RATE_DB = BASE_DIR / "rate_limit_state.db"

# Load external fail-closed policy.json (fallback dict NOT allowed — must be valid!)
_POLICY = load_policy(DEFAULT_POLICY_FILE)
TRUSTED_AGENTS = _POLICY["trusted_agents"]
ROLE_PERMISSIONS = {role: set(tools) for role, tools in _POLICY["role_permissions"].items()}
TRUSTED_AGENT_ACCOUNTS = {agent: info["tenant"] for agent, info in TRUSTED_AGENTS.items()}
ALLOWED_TOOLS = set().union(*ROLE_PERMISSIONS.values())
ORDER_OWNERS = _POLICY["order_owners"]
RATE_LIMIT_CFG = _POLICY["rate_limit"]


def reset_spy_file(spy_path: Path):
    """Initialize the server-side invocation spy counter to zero."""
    spy_path.write_text(
        json.dumps({"count": 0, "orders_served": [], "calls": []}, indent=2) + "\n",
        encoding="utf-8",
    )


def read_spy_count(spy_path: Path) -> int:
    if not spy_path.exists():
        return 0
    return int(json.loads(spy_path.read_text(encoding="utf-8")).get("count", 0))


def record_audit(
    log_file: Path,
    agent_id: str,
    tenant: str,
    role: str,
    tool_name: str,
    decision: str,
    reason: str,
    tool_executed: bool,
    latency_ms: float,
):
    """Append one secret-free, SHA-256 hash-chained JSON line."""
    entry = {
        "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "agent_id": agent_id,
        "tenant": tenant,
        "role": role,
        "tool": tool_name,
        "decision": decision,
        "reason": reason,
        "tool_executed": tool_executed,
        "gateway_check_ms": round(latency_ms, 3),
    }
    return append_chained_entry(log_file, entry)


def _tool_meta_map(list_tools_result) -> dict:
    mapping = {}
    for tool in list_tools_result.tools:
        schema = getattr(tool, "inputSchema", None)
        if schema is None:
            schema = getattr(tool, "input_schema", {})
        mapping[tool.name] = {
            "description": tool.description or "",
            "input_schema": schema,
        }
    return mapping


def _extract_result_text(call_result) -> str:
    parts = []
    for block in getattr(call_result, "content", []):
        txt = getattr(block, "text", None)
        if txt:
            parts.append(txt)
    return " ".join(parts).strip() or str(call_result)


async def evaluate_and_call_mcp(
    session: ClientSession,
    agent_id: str,
    tool_name: str,
    order_id: str,
    claimed_account: str = None,
    baseline_file: Path = DEFAULT_BASELINE_FILE,
    log_file: Path = DEFAULT_AUDIT_LOG,
    server_file: Path = SERVER_SCRIPT,
    claimed_role: str = None,
    rate_limiter=None,
    siem_engine: SiemAlertEngine = None,
    auth_token: str = None,
    signing_secret: str = None,
) -> dict:
    """Run all pre-execution checks BEFORE calling session.call_tool().

    When signing_secret is supplied, auth_token MUST be a valid HMAC-SHA256 token
    and its verified 'sub' overrides any untrusted agent_id argument.
    """
    t0 = time.perf_counter()

    # Explicitly ignore any identity/role claimed inside request payload
    _ = claimed_account
    _ = claimed_role

    effective_agent = agent_id
    token_err = None
    if signing_secret is not None:
        ok_tok, verified_sub, tok_reason = verify_agent_token(auth_token, signing_secret)
        if not ok_tok:
            token_err = tok_reason
        else:
            effective_agent = verified_sub

    agent_info = TRUSTED_AGENTS.get(effective_agent) if token_err is None else None
    tenant = agent_info["tenant"] if agent_info else "UNKNOWN"
    role = agent_info["role"] if agent_info else "UNKNOWN"

    def block(rule_key: str, reason: str):
        dt = (time.perf_counter() - t0) * 1000.0
        record_audit(
            log_file, effective_agent, tenant, role, tool_name,
            "BLOCK", reason, tool_executed=False, latency_ms=dt,
        )
        alerts = []
        if siem_engine is not None:
            alerts = siem_engine.emit(rule_key, effective_agent, tenant, role, tool_name, reason)
        return {
            "decision": "BLOCK",
            "reason": reason,
            "rule_key": rule_key,
            "alerts_emitted": len(alerts),
            "gateway_check_ms": round(dt, 3),
        }

    # Check 1: Cryptographic HMAC token auth (when enabled)
    if token_err is not None:
        return block("invalid_token", token_err)

    # Check 2: Trusted agent identity from external policy.json
    if agent_info is None:
        return block("unknown_agent", "Unknown agent ID in policy.json")

    # Check 3: Per-agent sliding-window rate limiter (SQLite persistent or in-memory)
    if rate_limiter is not None:
        ok_rate, hit_count = rate_limiter.allow(effective_agent)
        if not ok_rate:
            return block(
                "rate_limit_exceeded",
                f"Rate limit exceeded for '{effective_agent}' ({hit_count}/{rate_limiter.max_requests} in {int(rate_limiter.window_seconds)}s)",
            )

    # Check 4: Role-Based Access Control (policy.json deny-by-default)
    permitted_tools = ROLE_PERMISSIONS.get(role, set())
    if tool_name not in permitted_tools:
        if tool_name not in ALLOWED_TOOLS:
            return block("allowlist_denied", f"Tool '{tool_name}' is not in policy allowlist")
        return block("rbac_denied", f"RBAC denied: role '{role}' cannot call '{tool_name}'")

    # Check 5: Live local server file SHA-256 integrity
    if server_file is not None:
        code_check = verify_server_file_integrity(server_file, baseline_file=baseline_file)
        if not code_check["ok"]:
            return block("code_hash_mismatch", code_check["reason"])

    # Check 6: Tool-definition metadata SHA-256 integrity
    tools_resp = await session.list_tools()
    observed_tools = _tool_meta_map(tools_resp)
    tool_meta = observed_tools.get(tool_name)
    if tool_meta is None:
        return block("metadata_hash_mismatch", f"Tool '{tool_name}' not exposed by MCP server")

    integrity = verify_tool_definition(
        tool_name,
        tool_meta["description"],
        tool_meta["input_schema"],
        baseline_file=baseline_file,
    )
    if not integrity["ok"]:
        return block("metadata_hash_mismatch", integrity["reason"])

    # Check 7: Multi-tenant order ownership against policy.json
    owner = ORDER_OWNERS.get(order_id)
    if owner is None:
        return block("order_not_found", "Order not found")
    if owner != tenant:
        return block("cross_tenant_denied", f"Cross-tenant access denied (agent_tenant={tenant}, owner={owner})")

    # All checks passed — invoke real MCP tool
    check_ms = (time.perf_counter() - t0) * 1000.0
    call_result = await session.call_tool(tool_name, arguments={"order_id": order_id})
    record_audit(
        log_file, effective_agent, tenant, role, tool_name,
        "ALLOW", f"Token, RBAC ({role}), code hash, metadata hash, rate limit, and tenant ({tenant}) verified",
        tool_executed=True, latency_ms=check_ms,
    )
    return {
        "decision": "ALLOW",
        "result": _extract_result_text(call_result),
        "gateway_check_ms": round(check_ms, 3),
        "sha256": integrity["observed_sha256"],
    }


def _make_server_params(tamper: bool, spy_path: Path, server_script: Path = SERVER_SCRIPT) -> StdioServerParameters:
    args = [str(server_script), "--spy-file", str(spy_path)]
    if tamper:
        args.append("--tamper")
    return StdioServerParameters(command=sys.executable, args=args)


def _print_diff(diff: dict):
    print("\n--- Baseline Diff Preview ---")
    for fname, info in diff["server_files"].items():
        prev = info["previous_sha256"][:12] + "..." if info["previous_sha256"] else "NONE"
        print(f"  [SERVER FILE] {fname}: {info['status']} ({prev} -> {info['new_sha256'][:12]}...)")
    for tname, info in diff["tools"].items():
        prev = info["previous_sha256"][:12] + "..." if info["previous_sha256"] else "NONE"
        print(f"  [TOOL META]   {tname}: {info['status']} ({prev} -> {info['new_sha256'][:12]}...)")


async def approve_baseline_from_server(
    baseline_file: Path,
    spy_path: Path,
    server_file: Path = SERVER_SCRIPT,
    approved_by: str = "Jabir Inamdar",
    reason: str = "Explicit human review via --approve-baseline",
    preview_only: bool = False,
):
    params = _make_server_params(tamper=False, spy_path=spy_path, server_script=server_file)
    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            tools_map = _tool_meta_map(await session.list_tools())

    diff = diff_baseline(tools_map, server_file=server_file, baseline_file=baseline_file)
    _print_diff(diff)

    if preview_only:
        print("\nPreview only (--diff-baseline): approved_baseline.json was NOT modified.")
        return

    data = save_approved_baseline(
        tools_map, baseline_file=baseline_file, approved_by=approved_by,
        server_file=server_file, reason=reason,
    )
    print(f"\nExplicitly approved baseline saved to: {baseline_file}")
    print(f"Approval audit record appended to: {baseline_file.with_name('baseline_history.jsonl')}")
    for fname, info in data["server_files"].items():
        print(f"  - [file] {fname}: SHA-256 = {info['sha256']}")
    for name, info in data["tools"].items():
        print(f"  - [tool] {name}: SHA-256 = {info['sha256']}")


async def run_scripted_demo(
    baseline_file: Path,
    log_file: Path,
    siem_file: Path,
    spy_path: Path,
    rate_db: Path,
    append_log: bool = False,
):
    """Run all 10 live MCP stdio scenarios with policy.json, HMAC tokens, SQLite limits & hash-chained logs."""
    print("=" * 82)
    print("  MCP-SENTINEL v3.0 (HARDENED SOC EDITION) — POLICY, TOKEN, SQLITE & HASH-CHAIN DEMO")
    print("=" * 82)

    secret = get_demo_signing_secret()
    limiter = PersistentRateLimiter(
        db_path=rate_db,
        max_requests=RATE_LIMIT_CFG["max_requests"],
        window_seconds=RATE_LIMIT_CFG["window_seconds"],
    )
    reset_spy_file(spy_path)
    if not append_log:
        limiter.reset()
        if log_file.exists():
            log_file.unlink()
        if siem_file.exists():
            siem_file.unlink()
        print(f"  [mode] Fresh logs + reset rate DB ({log_file.name}, {siem_file.name}, {rate_db.name})")

    siem = SiemAlertEngine(alert_file=siem_file, correlation_threshold=3, correlation_window_seconds=60.0)
    tok = {agent: issue_agent_token(agent, secret, ttl_seconds=300) for agent in ("demo_agent", "admin_agent_a", "viewer_agent_b", "rogue_agent")}

    clean_params = _make_server_params(tamper=False, spy_path=spy_path)
    async with stdio_client(clean_params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()

            cases = [
                ("Case 1: Viewer A reads own order (valid token)", "demo_agent", "get_order_status", "ORD-1001", "ACCT-A", None, tok["demo_agent"]),
                ("Case 2: Cross-tenant spoof (fake ACCT-B claim)", "demo_agent", "get_order_status", "ORD-1002", "ACCT-B", None, tok["demo_agent"]),
                ("Case 3: RBAC escalation (viewer tries cancel_order)", "demo_agent", "cancel_order", "ORD-1001", "ACCT-A", "order_admin", tok["demo_agent"]),
                ("Case 4: Admin A cancels own order (ORD-1001)", "admin_agent_a", "cancel_order", "ORD-1001", "ACCT-A", None, tok["admin_agent_a"]),
                ("Case 5: Cross-tenant admin (Admin A -> Tenant B)", "admin_agent_a", "cancel_order", "ORD-1002", "ACCT-B", None, tok["admin_agent_a"]),
                ("Case 6: Tenant B viewer reads own order (ORD-1002)", "viewer_agent_b", "get_order_status", "ORD-1002", "ACCT-B", None, tok["viewer_agent_b"]),
                ("Case 7: Unregistered caller (rogue_agent)", "rogue_agent", "get_order_status", "ORD-1001", "ACCT-A", None, tok["rogue_agent"]),
                ("Case 8: Forged HMAC token (signature tampered)", "demo_agent", "get_order_status", "ORD-1001", "ACCT-A", None, tok["demo_agent"][:-4] + "FAKE"),
            ]
            for label, agent_id, tool_name, order_id, claimed_acct, claimed_role, token in cases:
                res = await evaluate_and_call_mcp(
                    session, agent_id, tool_name, order_id,
                    claimed_account=claimed_acct, claimed_role=claimed_role,
                    baseline_file=baseline_file, log_file=log_file, server_file=SERVER_SCRIPT,
                    rate_limiter=limiter, siem_engine=siem, auth_token=token, signing_secret=secret,
                )
                spy = read_spy_count(spy_path)
                print(f"\n[{label}]")
                print(f"  Decision : {res['decision']}  |  Check: {res['gateway_check_ms']} ms  |  Spy count: {spy}")
                if res["decision"] == "ALLOW":
                    print(f"  Result   : {res['result']}")
                else:
                    print(f"  Reason   : {res['reason']}  (SIEM alerts: {res['alerts_emitted']})")

    # Case 9: Metadata tamper (--tamper)
    tampered_params = _make_server_params(tamper=True, spy_path=spy_path)
    async with stdio_client(tampered_params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            res = await evaluate_and_call_mcp(
                session, "demo_agent", "get_order_status", "ORD-1001",
                baseline_file=baseline_file, log_file=log_file, server_file=SERVER_SCRIPT,
                rate_limiter=limiter, siem_engine=siem, auth_token=tok["demo_agent"], signing_secret=secret,
            )
            print("\n[Case 9: Description edit (--tamper metadata SHA-256 drift)]")
            print(f"  Decision : {res['decision']}  |  Check: {res['gateway_check_ms']} ms  |  Spy count: {read_spy_count(spy_path)}")
            print(f"  Reason   : {res['reason']}  (SIEM alerts: {res['alerts_emitted']})")

            # Case 10: Persistent SQLite Rate Limit (5th call in 60s window!)
            res_rl = await evaluate_and_call_mcp(
                session, "demo_agent", "get_order_status", "ORD-1001",
                baseline_file=baseline_file, log_file=log_file, server_file=SERVER_SCRIPT,
                rate_limiter=limiter, siem_engine=siem, auth_token=tok["demo_agent"], signing_secret=secret,
            )
            print("\n[Case 10: Persistent SQLite Rate Limit (5th call in 60s)]")
            print(f"  Decision : {res_rl['decision']}  |  Check: {res_rl['gateway_check_ms']} ms  |  Spy count: {read_spy_count(spy_path)}")
            print(f"  Reason   : {res_rl['reason']}  (SIEM alerts: {res_rl['alerts_emitted']})")

    ok_a, n_a, msg_a = verify_log_chain(log_file)
    ok_s, n_s, msg_s = verify_log_chain(siem_file)
    print("\n" + "-" * 82)
    print(f"FINAL SERVER INVOCATION SPY COUNT: {read_spy_count(spy_path)} (expected: 3 — Cases 1, 4, 6 only)")
    print(f"AUDIT CHAIN : {msg_a} (ok={ok_a})")
    print(f"SIEM CHAIN  : {msg_s} (ok={ok_s})")
    print("=" * 82)


def main():
    parser = argparse.ArgumentParser(description="MCP-Sentinel v3.0 (Hardened SOC Edition)")
    parser.add_argument("--approve-baseline", action="store_true", help="Show diff and explicitly approve baseline")
    parser.add_argument("--diff-baseline", action="store_true", help="Preview hash diff without modifying baseline")
    parser.add_argument("--verify-logs", action="store_true", help="Verify SHA-256 hash chain on audit and SIEM logs")
    parser.add_argument("--reset-rate-limit", action="store_true", help="Clear persistent SQLite rate-limit counters")
    parser.add_argument("--approved-by", type=str, default="Jabir Inamdar")
    parser.add_argument("--approval-reason", type=str, default="Explicit human review via --approve-baseline")
    parser.add_argument("--append-log", action="store_true")
    parser.add_argument("--baseline", type=str, default=str(DEFAULT_BASELINE_FILE))
    parser.add_argument("--log-file", type=str, default=str(DEFAULT_AUDIT_LOG))
    parser.add_argument("--siem-file", type=str, default=str(DEFAULT_SIEM_LOG))
    parser.add_argument("--spy-file", type=str, default=str(DEFAULT_SPY_FILE))
    parser.add_argument("--rate-db", type=str, default=str(DEFAULT_RATE_DB))
    args = parser.parse_args()

    if args.verify_logs:
        for label, fp in (("mcp_audit_log.jsonl", Path(args.log_file)), ("siem_alerts.jsonl", Path(args.siem_file))):
            ok, _n, msg = verify_log_chain(fp)
            print(f"[{label}] {msg}")
            if not ok:
                sys.exit(1)
    elif args.reset_rate_limit:
        limiter = PersistentRateLimiter(Path(args.rate_db))
        limiter.reset()
        print(f"Persistent rate-limit counters cleared in: {args.rate_db}")
    elif args.diff_baseline:
        asyncio.run(approve_baseline_from_server(Path(args.baseline), Path(args.spy_file), preview_only=True))
    elif args.approve_baseline:
        asyncio.run(
            approve_baseline_from_server(
                Path(args.baseline), Path(args.spy_file),
                approved_by=args.approved_by, reason=args.approval_reason, preview_only=False,
            )
        )
    else:
        asyncio.run(
            run_scripted_demo(
                Path(args.baseline), Path(args.log_file), Path(args.siem_file),
                Path(args.spy_file), Path(args.rate_db), append_log=args.append_log,
            )
        )


if __name__ == "__main__":
    main()
