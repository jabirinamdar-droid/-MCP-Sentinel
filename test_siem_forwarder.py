"""
MCP-Sentinel — SIEM HTTP Forwarder & Collector Integration Tests

Proves:
  1. Valid Bearer token + intact SHA-256 entry_hash -> HTTP 200, stored in isolated receiver file.
  2. Wrong Bearer token -> HTTP 401 Unauthorized, nothing written to receiver store.
  3. Tampered alert payload (broken entry_hash) -> HTTP 400 Bad Request, rejected by SIEM.
"""

import json
import tempfile
import threading
import unittest
from pathlib import Path

from hardening import append_chained_entry
from siem_forwarder import create_server, forward_alerts


class TestSiemForwarder(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.tdir = Path(self.tmp.name)
        self.alerts_file = self.tdir / "siem_alerts.jsonl"
        self.store_file = self.tdir / "siem_receiver" / "received_alerts.jsonl"
        self.token = "test-ingest-secret"

        # Bind ephemeral free localhost port (zero port conflicts)
        self.server = create_server("127.0.0.1", 0, self.token, self.store_file)
        port = self.server.server_address[1]
        self.endpoint = f"http://127.0.0.1:{port}/ingest"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

        append_chained_entry(self.alerts_file, {
            "alert_id": "ALT-0001", "severity": "HIGH", "rule_id": "MCP-006",
            "agent_id": "demo_agent", "reason": "Cross-tenant denied",
        })
        append_chained_entry(self.alerts_file, {
            "alert_id": "ALT-0002", "severity": "CRITICAL", "rule_id": "MCP-010",
            "agent_id": "demo_agent", "reason": "Forged token",
        })

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)
        self.tmp.cleanup()

    def test_valid_alerts_forwarded_and_stored(self):
        res = forward_alerts(self.alerts_file, self.endpoint, self.token)
        self.assertEqual(res["sent"], 2)
        self.assertEqual(res["failed"], 0)
        stored = [json.loads(ln) for ln in self.store_file.read_text(encoding="utf-8").splitlines() if ln.strip()]
        self.assertEqual(len(stored), 2)
        self.assertEqual(stored[0]["alert_id"], "ALT-0001")
        self.assertEqual(stored[1]["rule_id"], "MCP-010")

    def test_wrong_token_rejected_with_401(self):
        res = forward_alerts(self.alerts_file, self.endpoint, "wrong-token")
        self.assertEqual(res["sent"], 0)
        self.assertEqual(res["failed"], 2)
        self.assertTrue(all(d["status"] == 401 for d in res["details"]))
        self.assertFalse(self.store_file.exists())

    def test_tampered_alert_rejected_with_400(self):
        tampered = self.alerts_file.read_text(encoding="utf-8").replace("HIGH", "LOW", 1)
        self.alerts_file.write_text(tampered, encoding="utf-8")
        res = forward_alerts(self.alerts_file, self.endpoint, self.token)
        self.assertEqual(res["sent"], 1)  # ALT-0002 intact still accepted
        self.assertEqual(res["failed"], 1)  # ALT-0001 tampered rejected!
        statuses = sorted(d["status"] for d in res["details"])
        self.assertEqual(statuses, [200, 400])


if __name__ == "__main__":
    unittest.main()
