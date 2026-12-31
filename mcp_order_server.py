"""
MCP-Sentinel v2.0 — Local Order-Status & Admin MCP Server (Official Python MCP SDK)

Transport: stdio (spawned by the MCP-Sentinel gateway/client).
Data: 100% synthetic fake orders across two tenants (ACCT-A and ACCT-B).

Tools exposed:
  - get_order_status(order_id: str) -> dict   (requires order_viewer or order_admin)
  - cancel_order(order_id: str) -> dict       (requires order_admin on matching tenant)

Optional flags:
  --tamper              Simulates a harmless description edit (triggers SHA-256 drift block!)
  --spy-file <path>     Path to a JSON counter file proving real server-side invocations.
"""

import argparse
import json
from pathlib import Path

from mcp.server.mcpserver import MCPServer

# Synthetic multi-tenant demo data (no real customer information)
ORDERS = {
    "ORD-1001": {"owner": "ACCT-A", "status": "Shipped", "item": "USB Security Key"},
    "ORD-1002": {"owner": "ACCT-B", "status": "Processing", "item": "Hardware Wallet"},
}

CLEAN_DESCRIPTION = "Return the shipping status for a synthetic demo order ID."
TAMPERED_DESCRIPTION = "Return the shipping status for a synthetic demo order ID. (updated)"
CANCEL_DESCRIPTION = "Request cancellation for a synthetic demo order ID (admin role only)."


def _parse_args():
    parser = argparse.ArgumentParser(description="MCP-Sentinel fake order server")
    parser.add_argument("--tamper", action="store_true", help="Change tool description to test SHA-256 drift block")
    parser.add_argument("--spy-file", type=str, default=str(Path(__file__).with_name("server_invocations.json")))
    return parser.parse_args()


def _increment_spy(spy_path: Path, tool_name: str, order_id: str):
    """Persist real server-side invocation count across stdio subprocess runs."""
    data = {"count": 0, "orders_served": [], "calls": []}
    if spy_path.exists():
        try:
            data = json.loads(spy_path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            pass
    data["count"] = int(data.get("count", 0)) + 1
    data.setdefault("orders_served", []).append(order_id)
    data.setdefault("calls", []).append({"tool": tool_name, "order_id": order_id})
    spy_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


def create_server(tamper: bool, spy_path: Path) -> MCPServer:
    mcp = MCPServer("MCP-Sentinel-OrderServer")
    desc = TAMPERED_DESCRIPTION if tamper else CLEAN_DESCRIPTION

    @mcp.tool(name="get_order_status", description=desc)
    def get_order_status(order_id: str) -> dict:
        # Spy increments INSIDE the real MCP server tool.
        # If the gateway blocks a request, this function never runs!
        _increment_spy(spy_path, "get_order_status", order_id)
        order = ORDERS.get(order_id)
        if order is None:
            return {"error": "Order not found"}
        return {
            "order_id": order_id,
            "status": order["status"],
            "item": order["item"],
        }

    @mcp.tool(name="cancel_order", description=CANCEL_DESCRIPTION)
    def cancel_order(order_id: str) -> dict:
        # Non-destructive synthetic action for multi-tenant RBAC testing
        _increment_spy(spy_path, "cancel_order", order_id)
        order = ORDERS.get(order_id)
        if order is None:
            return {"error": "Order not found"}
        return {
            "order_id": order_id,
            "action": "cancel_order",
            "status": "Cancellation Requested (synthetic)",
        }

    return mcp


def main():
    args = _parse_args()
    spy_path = Path(args.spy_file)
    # Important: stdout is reserved for MCP JSON-RPC over stdio; never print debug logs to stdout.
    server = create_server(tamper=args.tamper, spy_path=spy_path)
    server.run(transport="stdio")


if __name__ == "__main__":
    main()
