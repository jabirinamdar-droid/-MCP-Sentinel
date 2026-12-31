from datetime import datetime, timezone

# 1. Trusted local configuration (Gateway sirf isi par bharosa karta hai)
TRUSTED_AGENT_ACCOUNTS = {
    "demo_agent": "ACCT-A",
}

# 2. Synthetic (fake) order data: 2 accounts, 1 order each
ORDERS = {
    "ORD-1001": {"owner": "ACCT-A", "status": "Shipped", "item": "USB Security Key"},
    "ORD-1002": {"owner": "ACCT-B", "status": "Processing", "item": "Hardware Wallet"},
}

# 3. Spy counter: yeh prove karega ki blocked request tool tak kabhi nahi gayi
tool_call_count = 0


def get_order_status(order_id):
    """Fake local tool that returns status of an order."""
    global tool_call_count
    tool_call_count += 1
    order = ORDERS.get(order_id)
    return {
        "order_id": order_id,
        "status": order["status"],
        "item": order["item"],
    }


def log_decision(tool_name, decision, reason):
    """Print a clean, readable audit record without leaking secrets."""
    timestamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
    print(f"[LOG] time={timestamp} | tool={tool_name} | decision={decision} | reason={reason}")


def gateway_check_and_call(agent_id, tool_name, order_id, claimed_account=None):
    """Authorization gateway: checks trusted ownership BEFORE calling the tool."""
    # Never trust claimed_account sent inside the request!
    trusted_account = TRUSTED_AGENT_ACCOUNTS.get(agent_id)
    if trusted_account is None:
        reason = "Unknown agent ID in trusted config"
        log_decision(tool_name, "BLOCK", reason)
        return {"decision": "BLOCK", "reason": reason}

    if tool_name != "get_order_status":
        reason = "Unknown or disallowed tool"
        log_decision(tool_name, "BLOCK", reason)
        return {"decision": "BLOCK", "reason": reason}

    order = ORDERS.get(order_id)
    if order is None:
        reason = "Order not found"
        log_decision(tool_name, "BLOCK", reason)
        return {"decision": "BLOCK", "reason": reason}

    if order["owner"] != trusted_account:
        reason = f"Cross-account access denied (agent={trusted_account}, owner={order['owner']})"
        log_decision(tool_name, "BLOCK", reason)
        return {"decision": "BLOCK", "reason": reason}

    log_decision(tool_name, "ALLOW", "Agent owns this order")
    result = get_order_status(order_id)
    return {"decision": "ALLOW", "result": result}


def run_scripted_client():
    print("=== MCP-Sentinel | Week 1 Day 1 Demo (Scripted Client) ===\n")

    # Request 1: Allowed (demo_agent belongs to ACCT-A, asks for ACCT-A's order)
    print("Request 1: ORD-1001 (Account A's order)")
    res1 = gateway_check_and_call(
        agent_id="demo_agent",
        tool_name="get_order_status",
        order_id="ORD-1001",
        claimed_account="ACCT-A",
    )
    print(f"Response 1: {res1}")
    print(f"Tool invocation count after Request 1: {tool_call_count}\n")

    # Request 2: Blocked (even though request lies and claims ACCT-B!)
    print("Request 2: ORD-1002 (Account B's order, claimed_account='ACCT-B')")
    res2 = gateway_check_and_call(
        agent_id="demo_agent",
        tool_name="get_order_status",
        order_id="ORD-1002",
        claimed_account="ACCT-B",
    )
    print(f"Response 2: {res2}")
    print(f"Tool invocation count after Request 2: {tool_call_count}\n")


if __name__ == "__main__":
    run_scripted_client()