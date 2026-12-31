import json
from datetime import datetime, timezone
from pathlib import Path

# Trusted local config (Gateway sirf isi mapping par bharosa karta hai)
TRUSTED_AGENT_ACCOUNTS = {
    "demo_agent": "ACCT-A",
}

# Allowlist (Deny-by-default: jo tool yahan nahi, woh block)
ALLOWED_TOOLS = {"get_order_status"}

# Synthetic demo data (2 fake accounts, 1 order each)
ORDERS = {
    "ORD-1001": {"owner": "ACCT-A", "status": "Shipped", "item": "USB Security Key"},
    "ORD-1002": {"owner": "ACCT-B", "status": "Processing", "item": "Hardware Wallet"},
}


class OrderGateway:
    """Authorization gateway + local fake tool with an isolated call spy."""

    def __init__(self, log_file=None):
        self.tool_call_count = 0
        self.log_file = Path(log_file) if log_file else Path(__file__).with_name("audit_log.jsonl")

    def get_order_status(self, order_id):
        """Fake local tool (runs ONLY after all security checks pass)."""
        self.tool_call_count += 1
        order = ORDERS[order_id]
        return {
            "order_id": order_id,
            "status": order["status"],
            "item": order["item"],
        }

    def record_audit(self, tool_name, decision, reason, tool_executed):
        """Append one minimal, secret-free JSON line to the audit log."""
        entry = {
            "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "tool": tool_name,
            "decision": decision,
            "reason": reason,
            "tool_executed": tool_executed,
        }
        with self.log_file.open("a", encoding="utf-8") as f:
            f.write(json.dumps(entry) + "\n")
        return entry

    def check_and_call(self, agent_id, tool_name, order_id, claimed_account=None):
        """Check agent, tool allowlist, order existence, and ownership BEFORE tool execution.

        Note: In this local Week 1 demo, agent_id is simulated by the caller.
        In production, agent_id must come from real auth (JWT / mTLS / API token).
        claimed_account from the request payload is NEVER trusted.
        """
        trusted_account = TRUSTED_AGENT_ACCOUNTS.get(agent_id)
        if trusted_account is None:
            reason = "Unknown agent ID in trusted config"
            self.record_audit(tool_name, "BLOCK", reason, tool_executed=False)
            return {"decision": "BLOCK", "reason": reason}

        if tool_name not in ALLOWED_TOOLS:
            reason = f"Tool '{tool_name}' is not in allowlist"
            self.record_audit(tool_name, "BLOCK", reason, tool_executed=False)
            return {"decision": "BLOCK", "reason": reason}

        order = ORDERS.get(order_id)
        if order is None:
            reason = "Order not found"
            self.record_audit(tool_name, "BLOCK", reason, tool_executed=False)
            return {"decision": "BLOCK", "reason": reason}

        if order["owner"] != trusted_account:
            reason = f"Cross-account access denied (agent={trusted_account}, owner={order['owner']})"
            self.record_audit(tool_name, "BLOCK", reason, tool_executed=False)
            return {"decision": "BLOCK", "reason": reason}

        result = self.get_order_status(order_id)
        self.record_audit(tool_name, "ALLOW", "Agent owns this order", tool_executed=True)
        return {"decision": "ALLOW", "result": result}