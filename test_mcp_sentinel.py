"""
MCP-Sentinel v2.0 — Automated Unit + Real End-to-End MCP Stdio Integration Tests

Proves:
  1. Metadata SHA-256 detects description/schema edits, missing baselines, and never auto-updates.
  2. Baseline governance logs every explicit approval to baseline_history.jsonl and computes diffs.
  3. Live server file SHA-256 catches hidden server code changes even when metadata stays identical!
  4. Multi-tenant RBAC enforces role permissions (order_viewer vs order_admin) AND tenant isolation
     (ACCT-A cannot touch ACCT-B, even with admin role or spoofed claimed_account / claimed_role).
  5. Real server-side spy counter proves blocked requests NEVER execute tool code.
"""

import asyncio
import json
import shutil
import tempfile
import unittest
from pathlib import Path

from mcp.client.session import ClientSession
from mcp.client.stdio import stdio_client

from integrity import (
    compute_tool_fingerprint,
    diff_baseline,
    save_approved_baseline,
    verify_server_file_integrity,
    verify_tool_definition,
)
from mcp_sentinel_gateway import (
    SERVER_SCRIPT,
    _make_server_params,
    evaluate_and_call_mcp,
    read_spy_count,
    reset_spy_file,
)


class TestToolAndCodeIntegrity(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.baseline = Path(self.tmp.name) / "baseline.json"
        self.history = Path(self.tmp.name) / "baseline_history.jsonl"
        self.fake_server = Path(self.tmp.name) / "fake_server.py"
        self.fake_server.write_text("print('clean v1')\n", encoding="utf-8")
        self.meta = {
            "get_order_status": {
                "description": "Return status.",
                "input_schema": {
                    "type": "object",
                    "properties": {"order_id": {"type": "string"}},
                    "required": ["order_id"],
                },
            }
        }

    def tearDown(self):
        self.tmp.cleanup()

    def test_missing_baseline_blocks(self):
        res = verify_tool_definition(
            "get_order_status", "Return status.",
            self.meta["get_order_status"]["input_schema"], self.baseline,
        )
        self.assertFalse(res["ok"])
        self.assertIn("missing", res["reason"].lower())

    def test_matching_baseline_and_history_log(self):
        save_approved_baseline(
            self.meta, baseline_file=self.baseline,
            server_file=self.fake_server, history_file=self.history,
            reason="Initial review",
        )
        res = verify_tool_definition(
            "get_order_status", "Return status.",
            self.meta["get_order_status"]["input_schema"], self.baseline,
        )
        self.assertTrue(res["ok"])
        self.assertTrue(verify_server_file_integrity(self.fake_server, self.baseline)["ok"])
        records = [json.loads(ln) for ln in self.history.read_text(encoding="utf-8").splitlines() if ln.strip()]
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["tool_changes"]["get_order_status"]["status"], "ADDED")
        self.assertEqual(records[0]["server_file_changes"]["fake_server.py"]["status"], "ADDED")

    def test_harmless_description_edit_blocks_and_no_silent_update(self):
        save_approved_baseline(self.meta, baseline_file=self.baseline, history_file=self.history)
        before = self.baseline.read_text(encoding="utf-8")
        res = verify_tool_definition(
            "get_order_status", "Return status. (edited)",
            self.meta["get_order_status"]["input_schema"], self.baseline,
        )
        after = self.baseline.read_text(encoding="utf-8")
        self.assertFalse(res["ok"])
        self.assertEqual(before, after)

    def test_schema_change_blocks(self):
        save_approved_baseline(self.meta, baseline_file=self.baseline, history_file=self.history)
        changed_schema = {
            "type": "object",
            "properties": {"order_id": {"type": "string"}, "export_url": {"type": "string"}},
            "required": ["order_id"],
        }
        res = verify_tool_definition("get_order_status", "Return status.", changed_schema, self.baseline)
        self.assertFalse(res["ok"])

    def test_hidden_server_code_edit_blocks_even_if_metadata_matches(self):
        save_approved_baseline(
            self.meta, baseline_file=self.baseline,
            server_file=self.fake_server, history_file=self.history,
        )
        # Simulate hidden server code change while keeping metadata identical
        self.fake_server.write_text("print('clean v1')\n# hidden backdoor line\n", encoding="utf-8")
        meta_check = verify_tool_definition(
            "get_order_status", "Return status.",
            self.meta["get_order_status"]["input_schema"], self.baseline,
        )
        code_check = verify_server_file_integrity(self.fake_server, self.baseline)
        self.assertTrue(meta_check["ok"])
        self.assertFalse(code_check["ok"])
        self.assertIn("mismatch", code_check["reason"].lower())

        diff = diff_baseline(self.meta, server_file=self.fake_server, baseline_file=self.baseline)
        self.assertEqual(diff["tools"]["get_order_status"]["status"], "UNCHANGED")
        self.assertEqual(diff["server_files"]["fake_server.py"]["status"], "CHANGED")

    def test_canonical_key_order_is_consistent(self):
        s1 = {"a": 1, "b": 2}
        s2 = {"b": 2, "a": 1}
        self.assertEqual(
            compute_tool_fingerprint("t", "d", s1),
            compute_tool_fingerprint("t", "d", s2),
        )


class TestMCPGatewayV2EndToEnd(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.baseline = Path(self.tmp.name) / "approved_baseline.json"
        self.history = Path(self.tmp.name) / "baseline_history.jsonl"
        self.log_file = Path(self.tmp.name) / "audit.jsonl"
        self.spy_file = Path(self.tmp.name) / "spy.json"
        self.server_copy = Path(self.tmp.name) / "mcp_order_server.py"
        shutil.copy2(SERVER_SCRIPT, self.server_copy)
        reset_spy_file(self.spy_file)

    def tearDown(self):
        self.tmp.cleanup()

    async def _approve_clean(self):
        params = _make_server_params(tamper=False, spy_path=self.spy_file, server_script=self.server_copy)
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
                save_approved_baseline(
                    tmap, baseline_file=self.baseline,
                    server_file=self.server_copy, history_file=self.history,
                )

    def _run_case(self, tamper, agent_id, tool_name, order_id, claimed_acct=None, claimed_role=None):
        async def _inner():
            params = _make_server_params(tamper=tamper, spy_path=self.spy_file, server_script=self.server_copy)
            async with stdio_client(params) as (read, write):
                async with ClientSession(read, write) as session:
                    await session.initialize()
                    return await evaluate_and_call_mcp(
                        session, agent_id, tool_name, order_id,
                        claimed_account=claimed_acct, claimed_role=claimed_role,
                        baseline_file=self.baseline, log_file=self.log_file,
                        server_file=self.server_copy,
                    )
        return asyncio.run(_inner())

    def test_e2e_rbac_multitenant_and_code_integrity(self):
        asyncio.run(self._approve_clean())

        # 1. Cross-tenant spoof (viewer A claims ACCT-B -> ORD-1002)
        r = self._run_case(False, "demo_agent", "get_order_status", "ORD-1002", "ACCT-B")
        self.assertEqual(r["decision"], "BLOCK")
        self.assertEqual(read_spy_count(self.spy_file), 0)
        self.assertNotIn("Hardware Wallet", self.log_file.read_text(encoding="utf-8"))

        # 2. RBAC privilege escalation (viewer A tries cancel_order, even claiming order_admin)
        r = self._run_case(False, "demo_agent", "cancel_order", "ORD-1001", "ACCT-A", "order_admin")
        self.assertEqual(r["decision"], "BLOCK")
        self.assertIn("rbac", r["reason"].lower())
        self.assertEqual(read_spy_count(self.spy_file), 0)

        # 3. Unknown tool denied globally
        r = self._run_case(False, "admin_agent_a", "delete_order", "ORD-1001", "ACCT-A")
        self.assertEqual(r["decision"], "BLOCK")
        self.assertEqual(read_spy_count(self.spy_file), 0)

        # 4. Multi-tenant isolation (Admin A tries Tenant B's ORD-1002)
        r = self._run_case(False, "admin_agent_a", "cancel_order", "ORD-1002", "ACCT-B")
        self.assertEqual(r["decision"], "BLOCK")
        self.assertIn("cross-tenant", r["reason"].lower())
        self.assertEqual(read_spy_count(self.spy_file), 0)

        # 5. Unknown agent denied
        r = self._run_case(False, "rogue_agent", "get_order_status", "ORD-1001", "ACCT-A")
        self.assertEqual(r["decision"], "BLOCK")
        self.assertEqual(read_spy_count(self.spy_file), 0)

        # 6. Metadata tampering (--tamper) denied
        r = self._run_case(True, "demo_agent", "get_order_status", "ORD-1001", "ACCT-A")
        self.assertEqual(r["decision"], "BLOCK")
        self.assertIn("mismatch", r["reason"].lower())
        self.assertEqual(read_spy_count(self.spy_file), 0)

        # 7. Allowed #1: Viewer A reads own order
        r = self._run_case(False, "demo_agent", "get_order_status", "ORD-1001", "ACCT-A")
        self.assertEqual(r["decision"], "ALLOW")
        self.assertEqual(read_spy_count(self.spy_file), 1)

        # 8. Allowed #2: Admin A cancels own order
        r = self._run_case(False, "admin_agent_a", "cancel_order", "ORD-1001", "ACCT-A")
        self.assertEqual(r["decision"], "ALLOW")
        self.assertEqual(read_spy_count(self.spy_file), 2)

        # 9. Allowed #3: Tenant B viewer reads own order
        r = self._run_case(False, "viewer_agent_b", "get_order_status", "ORD-1002", "ACCT-B")
        self.assertEqual(r["decision"], "ALLOW")
        self.assertEqual(read_spy_count(self.spy_file), 3)

        # 10. Hidden server code edit (metadata unchanged!) MUST BLOCK before tool runs
        with self.server_copy.open("a", encoding="utf-8") as f:
            f.write("\n# simulated silent code tamper\n")
        r = self._run_case(False, "demo_agent", "get_order_status", "ORD-1001", "ACCT-A")
        self.assertEqual(r["decision"], "BLOCK")
        self.assertIn("server file integrity mismatch", r["reason"].lower())
        self.assertEqual(read_spy_count(self.spy_file), 3)

        lines = [json.loads(ln) for ln in self.log_file.read_text(encoding="utf-8").splitlines() if ln.strip()]
        self.assertEqual(len(lines), 10)
        self.assertEqual(sum(1 for x in lines if x["tool_executed"]), 3)
        self.assertEqual(sum(1 for x in lines if not x["tool_executed"]), 7)


if __name__ == "__main__":
    unittest.main()
