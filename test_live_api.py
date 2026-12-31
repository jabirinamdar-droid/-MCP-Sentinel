"""
Automated tests for MCP-Sentinel v4.0 Local Live API Bridge (live_api_server.py).

Uses isolated temp files + ephemeral port 0 so verified Desktop v3.0 evidence logs
are never modified.
"""

import json
import tempfile
import threading
import unittest
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from live_api_server import SentinelApiContext, create_api_server
from mcp_sentinel_gateway import DEFAULT_BASELINE_FILE, reset_spy_file


def _req(url: str, method: str = "GET", payload: dict = None, headers: dict = None) -> tuple[int, dict]:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    hdrs = {"Content-Type": "application/json"}
    if headers:
        hdrs.update(headers)
    req = Request(url, data=data, headers=hdrs, method=method)
    try:
        with urlopen(req, timeout=20) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except HTTPError as exc:
        body = exc.read().decode("utf-8")
        exc.close()
        return exc.code, json.loads(body)


class TestLiveApiServer(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        td = Path(self.tmp.name)
        self.audit_log = td / "audit.jsonl"
        self.siem_log = td / "siem.jsonl"
        self.spy_file = td / "spy.json"
        self.rate_db = td / "rate.db"
        reset_spy_file(self.spy_file)

        self.ctx = SentinelApiContext(
            signing_secret="live-api-test-secret",
            baseline_file=DEFAULT_BASELINE_FILE,
            audit_log=self.audit_log,
            siem_log=self.siem_log,
            spy_file=self.spy_file,
            rate_db=self.rate_db,
            max_requests=2,
            window_seconds=60.0,
        )
        self.server = create_api_server("127.0.0.1", 0, self.ctx)
        self.port = self.server.server_address[1]
        self.base = f"http://127.0.0.1:{self.port}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)
        self.tmp.cleanup()

    def test_health_endpoint(self):
        code, data = _req(f"{self.base}/api/health")
        self.assertEqual(code, 200)
        self.assertEqual(data["status"], "ok")
        self.assertIn("demo_agent", data["trusted_agents"])
        self.assertEqual(data["spy_count"], 0)

    def test_evaluate_allow_forged_block_and_rate_limit(self):
        # 1) Issue valid token
        code, tok_data = _req(f"{self.base}/api/token", method="POST", payload={"agent_id": "demo_agent"})
        self.assertEqual(code, 200)
        tok = tok_data["token"]

        # 2) Valid request -> ALLOW (spy=1, quota=1/2)
        code, r1 = _req(
            f"{self.base}/api/evaluate",
            method="POST",
            payload={"agent_id": "demo_agent", "tool_name": "get_order_status", "order_id": "ORD-1001"},
            headers={"Authorization": f"Bearer {tok}"},
        )
        self.assertEqual(code, 200)
        self.assertEqual(r1["decision"], "ALLOW")
        self.assertEqual(r1["spy_count"], 1)

        # 3) Forged token -> BLOCK (spy stays 1)
        code, r_bad = _req(
            f"{self.base}/api/evaluate",
            method="POST",
            payload={"agent_id": "demo_agent", "tool_name": "get_order_status", "order_id": "ORD-1001", "auth_token": "abc.def"},
        )
        self.assertEqual(code, 200)
        self.assertEqual(r_bad["decision"], "BLOCK")
        self.assertEqual(r_bad["rule_key"], "invalid_token")
        self.assertEqual(r_bad["spy_count"], 1)

        # 4) Second valid request -> ALLOW (quota=2/2, spy=2)
        code, r2 = _req(
            f"{self.base}/api/evaluate",
            method="POST",
            payload={"agent_id": "demo_agent", "tool_name": "get_order_status", "order_id": "ORD-1001"},
            headers={"Authorization": f"Bearer {tok}"},
        )
        self.assertEqual(code, 200)
        self.assertEqual(r2["decision"], "ALLOW")
        self.assertEqual(r2["spy_count"], 2)

        # 5) Third valid request -> BLOCK by SQLite rate limiter (spy stays 2!)
        code, r3 = _req(
            f"{self.base}/api/evaluate",
            method="POST",
            payload={"agent_id": "demo_agent", "tool_name": "get_order_status", "order_id": "ORD-1001"},
            headers={"Authorization": f"Bearer {tok}"},
        )
        self.assertEqual(code, 200)
        self.assertEqual(r3["decision"], "BLOCK")
        self.assertEqual(r3["rule_key"], "rate_limit_exceeded")
        self.assertEqual(r3["spy_count"], 2)

        # 6) Verify hash chains + alerts + reset rate limit
        code, ver = _req(f"{self.base}/api/verify-logs", method="POST")
        self.assertEqual(code, 200)
        self.assertTrue(ver["ok"])
        self.assertEqual(ver["chains"]["audit_log"]["entries"], 4)

        code, alerts = _req(f"{self.base}/api/alerts")
        self.assertEqual(code, 200)
        self.assertGreaterEqual(alerts["count"], 2)

        code, rst = _req(f"{self.base}/api/reset-rate-limit", method="POST")
        self.assertEqual(code, 200)
        self.assertTrue(rst["ok"])

    def test_validation_and_tls_guard(self):
        code, err = _req(f"{self.base}/api/evaluate", method="POST", payload={"agent_id": "demo_agent"})
        self.assertEqual(code, 400)
        self.assertIn("required", err["error"])

        code, nf = _req(f"{self.base}/api/nonexistent")
        self.assertEqual(code, 404)
        self.assertIn("Unknown endpoint", nf["error"])

        with self.assertRaises(ValueError):
            create_api_server("127.0.0.1", 0, self.ctx, cert_file=Path("only_cert.pem"), key_file=None)


if __name__ == "__main__":
    unittest.main(verbosity=2)
