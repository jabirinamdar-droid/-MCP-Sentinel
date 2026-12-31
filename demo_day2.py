import json
from datetime import datetime, timezone
from pathlib import Path

# Trusted local config (Gateway sirf isi mapping ko maanta hai)
TRUSTED_AGENT_ACCOUNTS = {
    "demo_agent": "ACCT-A",
}

ALLOWED_TOOLS = {"get_order_status"}

# Synthetic demo data (2 fake accounts, 1 order each)
ORDERS = {
    "ORD-1001": {"owner": "ACCT-A", "status": "Shipped", "item": "USB Security Key"},
    "ORD-1002": {"owner": "ACCT-B", "status": "Processing", "item": "Hardware Wallet"},
}

LOG_FILE = Path(__file__).with_name("audit_log.jsonl")
tool_call_count = 0


def get_order_status(order_id):
    """Fake local tool that returns order status."""
    global tool_call_count
    tool_call_count += 1
    order = ORDERS[order_id]
    return {
        "order_id": order_id,
        "status": order["status"],
        "item": order["item"],
    }


def record_audit(tool_name, decision, reason, tool_executed):
    """Append one readable JSON line to audit_log.jsonl (no secrets or full payload)."""
    entry = {
        "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "tool": tool_name,
        "decision": decision,
        "reason": reason,
        "tool_executed": tool_executed,
    }
    with LOG_FILE.open("a", encoding="utf-8") as f:
        f.write(json.dumps(entry) + "\n")
    print(f"[LOG] {json.dumps(entry)}")


def gateway_check_and_call(agent_id, tool_name, order_id, claimed_account=None):
    """Check agent identity, tool allowlist, and order ownership BEFORE execution."""
    # Note: In Day 2 demo, agent_id is simulated by the scripted client.
    # In production, agent_id must come from real auth (JWT / mTLS / API token).
    # claimed_account from the request body is ALWAYS ignored.
    trusted_account = TRUSTED_AGENT_ACCOUNTS.get(agent_id)
    if trusted_account is None:
        reason = "Unknown agent ID in trusted config"
        record_audit(tool_name, "BLOCK", reason, tool_executed=False)
        return {"decision": "BLOCK", "reason": reason}

    if tool_name not in ALLOWED_TOOLS:
        reason = f"Tool '{tool_name}' is not in allowlist"
        record_audit(tool_name, "BLOCK", reason, tool_executed=False)
        return {"decision": "BLOCK", "reason": reason}

    order = ORDERS.get(order_id)
    if order is None:
        reason = "Order not found"
        record_audit(tool_name, "BLOCK", reason, tool_executed=False)
        return {"decision": "BLOCK", "reason": reason}

    if order["owner"] != trusted_account:
        reason = f"Cross-account access denied (agent={trusted_account}, owner={order['owner']})"
        record_audit(tool_name, "BLOCK", reason, tool_executed=False)
        return {"decision": "BLOCK", "reason": reason}

    result = get_order_status(order_id)
    record_audit(tool_name, "ALLOW", "Agent owns this order", tool_executed=True)
    return {"decision": "ALLOW", "result": result}


def run_scripted_client():
    print("=== MCP-Sentinel | Week 1 Day 2 Demo (Scripted Client) ===\n")

    test_requests = [
        ("Case 1 (Allowed - Account A)", "demo_agent", "get_order_status", "ORD-1001", "ACCT-A"),
        ("Case 2 (Cross-account spoof)", "demo_agent", "get_order_status", "ORD-1002", "ACCT-B"),
        ("Case 3 (Unknown tool)", "demo_agent", "delete_order", "ORD-1001", "ACCT-A"),
        ("Case 4 (Unknown agent)", "rogue_agent", "get_order_status", "ORD-1001", "ACCT-A"),
    ]

    for label, agent_id, tool_name, order_id, claimed_acct in test_requests:
        print(f"--- {label} ---")
        response = gateway_check_and_call(agent_id, tool_name, order_id, claimed_acct)
        print(f"Response: {response}")
        print(f"Tool invocation count: {tool_call_count}\n")

    print(f"Audit log saved to: {LOG_FILE}")


if __name__ == "__main__":
    run_scripted_client()