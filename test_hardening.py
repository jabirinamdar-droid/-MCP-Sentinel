"""
MCP-Sentinel v3.0 — Hardening Unit & Integration Tests

Proves all 4 resolved architectural weaknesses:
  1. Persistent SQLite Rate Limiter survives full object restarts (same DB file).
  2. HMAC-SHA256 Token Auth accepts valid tokens and blocks forged, missing, or expired tokens.
  3. Tamper-evident SHA-256 log chain verifies intact logs and detects even 1-char edits.
  4. External policy.json loader fails closed on missing or invalid JSON.
  5. End-to-end MCP gateway blocks forged HMAC tokens BEFORE touching the real server (spy = 0).
"""

import asyncio
import json
import tempfile
import unittest
from pathlib import Path

from mcp.client.session import ClientSession
from mcp.client.stdio import stdio_client

from hardening import (
    PersistentRateLimiter,
    append_chained_entry,
    issue_agent_token,
    load_policy,
    verify_agent_token,
    verify_log_chain,
)
from integrity import save_approved_baseline
from mcp_sentinel_gateway import (
    SERVER_SCRIPT,
    _make_server_params,
    evaluate_and_call_mcp,
    read_spy_count,
    reset_spy_file,
)


class TestHardeningUnit(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.tdir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_persistent_rate_limiter_survives_restart(self):
        db = self.tdir / "rate.db"
        rl1 = PersistentRateLimiter(db, max_requests=2, window_seconds=60.0)
        self.assertEqual(rl1.allow("demo_agent", now=100.0), (True, 1))
        self.assertEqual(rl1.allow("demo_agent", now=101.0), (True, 2))
        # Simulate full process restart: brand-new instance reading same SQLite file
        rl2 = PersistentRateLimiter(db, max_requests=2, window_seconds=60.0)
        self.assertEqual(rl2.allow("demo_agent", now=102.0), (False, 2))
        # After 60s window expires, allowed again
        self.assertEqual(rl2.allow("demo_agent", now=162.0), (True, 1))

    def test_hmac_token_valid_forged_and_expired(self):
        secret = "unit-test-secret-key"
        tok = issue_agent_token("demo_agent", secret, ttl_seconds=60, now=1000.0)
        ok, sub, _ = verify_agent_token(tok, secret, now=1010.0)
        self.assertTrue(ok)
        self.assertEqual(sub, "demo_agent")

        # Forged signature
        bad_sig = tok[:-4] + "ZZZZ"
        ok, sub, reason = verify_agent_token(bad_sig, secret, now=1010.0)
        self.assertFalse(ok)
        self.assertIsNone(sub)
        self.assertIn("signature", reason.lower())

        # Expired token
        ok, _sub, reason = verify_agent_token(tok, secret, now=1061.0)
        self.assertFalse(ok)
        self.assertIn("expired", reason.lower())

        # Missing token
        ok, _sub, _ = verify_agent_token("", secret, now=1010.0)
        self.assertFalse(ok)

    def test_hash_chained_log_detects_single_char_tamper(self):
        log = self.tdir / "chained.jsonl"
        append_chained_entry(log, {"event": "one", "decision": "ALLOW"})
        append_chained_entry(log, {"event": "two", "decision": "BLOCK"})
        ok, count, _ = verify_log_chain(log)
        self.assertTrue(ok)
        self.assertEqual(count, 2)

        # Edit 1 word in line 1 ("ALLOW" -> "BLOCK")
        tampered = log.read_text(encoding="utf-8").replace('"ALLOW"', '"BLOCK"', 1)
        log.write_text(tampered, encoding="utf-8")
        ok, _count, msg = verify_log_chain(log)
        self.assertFalse(ok)
        self.assertIn("line 1", msg.lower())

    def test_external_policy_loader_fails_closed(self):
        missing = self.tdir / "missing.json"
        with self.assertRaises(ValueError):
            load_policy(missing)

        bad = self.tdir / "bad.json"
        bad.write_text('{"trusted_agents": {}}', encoding="utf-8")
        with self.assertRaises(ValueError):
            load_policy(bad)


class TestTokenAuthEndToEnd(unittest.TestCase):
    def test_forged_token_blocked_before_mcp_server(self):
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            baseline = tdir / "baseline.json"
            log_file = tdir / "audit.jsonl"
            spy_file = tdir / "spy.json"
            reset_spy_file(spy_file)
            secret = "e2e-test-secret"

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

                        bad_tok = issue_agent_token("demo_agent", "wrong-secret", ttl_seconds=60)
                        r_bad = await evaluate_and_call_mcp(
                            session, "demo_agent", "get_order_status", "ORD-1001",
                            baseline_file=baseline, log_file=log_file, server_file=SERVER_SCRIPT,
                            auth_token=bad_tok, signing_secret=secret,
                        )
                        good_tok = issue_agent_token("demo_agent", secret, ttl_seconds=60)
                        r_good = await evaluate_and_call_mcp(
                            session, "wrong_untrusted_arg", "get_order_status", "ORD-1001",
                            baseline_file=baseline, log_file=log_file, server_file=SERVER_SCRIPT,
                            auth_token=good_tok, signing_secret=secret,
                        )
                        return r_bad, r_good

            r_bad, r_good = asyncio.run(_run())
            self.assertEqual(r_bad["decision"], "BLOCK")
            self.assertEqual(r_bad["rule_key"], "invalid_token")
            # Valid token's 'sub' overrides untrusted agent_id argument!
            self.assertEqual(r_good["decision"], "ALLOW")
            self.assertEqual(read_spy_count(spy_file), 1)
            ok, n, _ = verify_log_chain(log_file)
            self.assertTrue(ok)
            self.assertEqual(n, 2)


if __name__ == "__main__":
    unittest.main()
