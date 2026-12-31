import json
import tempfile
import unittest
from pathlib import Path

from sentinel_core import OrderGateway


class TestOrderGateway(unittest.TestCase):
    def setUp(self):
        # Har test ko apni fresh temporary log file milti hai (real audit_log.jsonl safe rehti hai)
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.log_path = Path(self.tmp_dir.name) / "test_audit.jsonl"
        self.gw = OrderGateway(log_file=self.log_path)

    def tearDown(self):
        self.tmp_dir.cleanup()

    def _read_last_log(self):
        lines = self.log_path.read_text(encoding="utf-8").strip().splitlines()
        return json.loads(lines[-1])

    def test_allow_account_a_order(self):
        res = self.gw.check_and_call("demo_agent", "get_order_status", "ORD-1001", "ACCT-A")
        self.assertEqual(res["decision"], "ALLOW")
        self.assertEqual(res["result"]["order_id"], "ORD-1001")
        self.assertEqual(self.gw.tool_call_count, 1)
        self.assertTrue(self._read_last_log()["tool_executed"])

    def test_block_cross_account_even_if_claimed(self):
        res = self.gw.check_and_call("demo_agent", "get_order_status", "ORD-1002", "ACCT-B")
        self.assertEqual(res["decision"], "BLOCK")
        self.assertEqual(self.gw.tool_call_count, 0)
        log = self._read_last_log()
        self.assertFalse(log["tool_executed"])
        self.assertNotIn("Hardware Wallet", json.dumps(log))

    def test_block_unknown_tool(self):
        res = self.gw.check_and_call("demo_agent", "delete_order", "ORD-1001", "ACCT-A")
        self.assertEqual(res["decision"], "BLOCK")
        self.assertEqual(self.gw.tool_call_count, 0)
        self.assertFalse(self._read_last_log()["tool_executed"])

    def test_block_unknown_agent(self):
        res = self.gw.check_and_call("rogue_agent", "get_order_status", "ORD-1001", "ACCT-A")
        self.assertEqual(res["decision"], "BLOCK")
        self.assertEqual(self.gw.tool_call_count, 0)

    def test_block_unknown_order(self):
        res = self.gw.check_and_call("demo_agent", "get_order_status", "ORD-9999", "ACCT-A")
        self.assertEqual(res["decision"], "BLOCK")
        self.assertEqual(self.gw.tool_call_count, 0)


if __name__ == "__main__":
    unittest.main()