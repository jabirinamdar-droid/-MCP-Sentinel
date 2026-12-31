"""
MCP-Sentinel v4.0 (Local Live API Bridge) — Real-Time HTTP/HTTPS Gateway API

Bridges the browser console (or any local REST client) directly to the real
Python 7-gate MCP gateway (mcp_sentinel_gateway.py), SQLite rate limiter,
hash-chained audit/SIEM logs, and optional TLS/HTTPS encryption.

Zero extra pip dependencies — Python stdlib ThreadingHTTPServer + ssl.

IMPORTANT (Honest Scope):
  - Intended for LOCAL real-time demos & integration testing (127.0.0.1).
  - For public/enterprise production, place behind a reverse proxy with CA-signed
    TLS, real IdP tokens (OAuth2/OIDC RS256 or mTLS), and a managed SIEM/Redis.

Usage:
  HTTP (local):   python live_api_server.py --port 8787
  HTTPS (TLS):    python live_api_server.py --port 8787 --cert cert.pem --key key.pem
"""

import argparse
import asyncio
import hmac
import json
import os
import ssl
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from mcp.client.session import ClientSession
from mcp.client.stdio import stdio_client

from cloud_store import init_cloud_rate_limiter, init_postgres_log_store
from hardening import (
    PersistentRateLimiter,
    get_demo_signing_secret,
    issue_agent_token,
    verify_log_chain,
)
from integrity import DEFAULT_BASELINE_FILE
from mcp_sentinel_gateway import (
    BASE_DIR,
    DEFAULT_AUDIT_LOG,
    DEFAULT_RATE_DB,
    DEFAULT_SIEM_LOG,
    DEFAULT_SPY_FILE,
    ORDER_OWNERS,
    RATE_LIMIT_CFG,
    SERVER_SCRIPT,
    TRUSTED_AGENTS,
    _make_server_params,
    evaluate_and_call_mcp,
    read_spy_count,
)
from soc_controls import SiemAlertEngine

MAX_BODY_BYTES = 65_536
ALLOWED_ORIGINS = {"http://127.0.0.1", "http://localhost", "null"}


def _read_jsonl(path: Path, limit: int = 200) -> list[dict]:
    if not path.exists():
        return []
    rows = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            rows.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return rows[-limit:]


def _chain_summary(path: Path) -> dict:
    ok, count, msg = verify_log_chain(path)
    return {"ok": ok, "entries": count, "message": msg}


class SentinelApiContext:
    """Shared thread-safe configuration and lock for the live API server."""

    def __init__(
        self,
        signing_secret: str,
        baseline_file: Path = DEFAULT_BASELINE_FILE,
        audit_log: Path = DEFAULT_AUDIT_LOG,
        siem_log: Path = DEFAULT_SIEM_LOG,
        spy_file: Path = DEFAULT_SPY_FILE,
        rate_db: Path = DEFAULT_RATE_DB,
        server_script: Path = SERVER_SCRIPT,
        max_requests: int = None,
        window_seconds: float = None,
    ):
        self.signing_secret = signing_secret
        self.baseline_file = Path(baseline_file)
        self.audit_log = Path(audit_log)
        self.siem_log = Path(siem_log)
        self.spy_file = Path(spy_file)
        self.rate_db = Path(rate_db)
        self.server_script = Path(server_script)
        self.max_requests = int(max_requests if max_requests is not None else RATE_LIMIT_CFG["max_requests"])
        self.window_seconds = float(window_seconds if window_seconds is not None else RATE_LIMIT_CFG["window_seconds"])
        self.rate_limiter, self.rate_limit_backend = init_cloud_rate_limiter(
            os.environ.get("REDIS_URL", ""),
            lambda: PersistentRateLimiter(
                self.rate_db,
                max_requests=self.max_requests,
                window_seconds=self.window_seconds,
            ),
            max_requests=self.max_requests,
            window_seconds=self.window_seconds,
        )
        self.pg_store, self.log_backend = init_postgres_log_store(os.environ.get("DATABASE_URL", ""))
        if self.pg_store is not None:
            try:
                self.pg_store.restore_jsonl("audit_log", self.audit_log)
                self.pg_store.restore_jsonl("siem_alerts", self.siem_log)
            except Exception as exc:
                sys.stderr.write(f"[cloud-store] Restore warning: {exc}\n")
        self.siem_engine = SiemAlertEngine(alert_file=self.siem_log)
        self.lock = threading.Lock()

    def evaluate_sync(
        self,
        agent_id: str,
        tool_name: str,
        order_id: str,
        auth_token: str = None,
        claimed_account: str = None,
        claimed_role: str = None,
        tamper: bool = False,
    ) -> dict:
        async def _run():
            params = _make_server_params(tamper=tamper, spy_path=self.spy_file, server_script=self.server_script)
            async with stdio_client(params) as (read, write):
                async with ClientSession(read, write) as session:
                    await session.initialize()
                    return await evaluate_and_call_mcp(
                        session=session,
                        agent_id=agent_id,
                        tool_name=tool_name,
                        order_id=order_id,
                        claimed_account=claimed_account,
                        claimed_role=claimed_role,
                        baseline_file=self.baseline_file,
                        log_file=self.audit_log,
                        server_file=self.server_script,
                        rate_limiter=self.rate_limiter,
                        siem_engine=self.siem_engine,
                        auth_token=auth_token,
                        signing_secret=self.signing_secret,
                    )

        # Serialize SQLite/hash-chain appends so concurrent requests never break prev_hash order.
        with self.lock:
            res = asyncio.run(_run())
            if self.pg_store is not None:
                try:
                    self.pg_store.sync_jsonl("audit_log", self.audit_log)
                    self.pg_store.sync_jsonl("siem_alerts", self.siem_log)
                except Exception as exc:
                    sys.stderr.write(f"[cloud-store] Sync warning: {exc}\n")
            res["spy_count"] = read_spy_count(self.spy_file)
            return res


def make_handler(ctx: SentinelApiContext):
    admin_token = os.environ.get("MCP_ADMIN_TOKEN", "").strip()
    disable_demo_token = os.environ.get("MCP_DISABLE_DEMO_TOKEN", "").strip().lower() in ("1", "true", "yes")
    token_hits: dict[str, list[float]] = {}
    token_hits_lock = threading.Lock()
    token_rate_max = int(os.environ.get("MCP_TOKEN_RATE_MAX", "10"))
    token_rate_window = 60.0

    class Handler(BaseHTTPRequestHandler):
        def _client_ip(self) -> str:
            xff = (self.headers.get("X-Forwarded-For") or "").split(",", 1)[0].strip()
            return xff or (self.client_address[0] if self.client_address else "unknown")

        def _require_admin(self) -> bool:
            if not admin_token:
                return True
            auth = (self.headers.get("Authorization") or "").strip()
            supplied = auth[7:].strip() if auth.lower().startswith("bearer ") else ""
            if supplied and hmac.compare_digest(supplied, admin_token):
                return True
            self._send_json(401, {"error": "Unauthorized: valid Bearer MCP_ADMIN_TOKEN required"})
            return False

        def _allow_token_issue(self) -> bool:
            now = time.time()
            ip = self._client_ip()
            with token_hits_lock:
                recent = [t for t in token_hits.get(ip, []) if now - t < token_rate_window]
                if len(recent) >= token_rate_max:
                    token_hits[ip] = recent
                    return False
                recent.append(now)
                token_hits[ip] = recent
                return True

        def log_message(self, fmt, *args):
            # Quiet clean logs (avoid dumping tokens/payloads).
            sys.stderr.write(f"[live-api] {self.address_string()} - {fmt % args}\n")

        def _cors_origin(self) -> str:
            origin = (self.headers.get("Origin") or "").strip()
            if origin in ALLOWED_ORIGINS or origin.startswith(("http://127.0.0.1:", "http://localhost:")):
                return origin
            return "http://127.0.0.1"

        def _send_json(self, code: int, payload: dict):
            raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Access-Control-Allow-Origin", self._cors_origin())
            self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization")
            self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.end_headers()
            self.wfile.write(raw)

        def _read_json_body(self) -> tuple[dict | None, str | None]:
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                return None, "Invalid Content-Length header"
            if length < 0 or length > MAX_BODY_BYTES:
                return None, f"Payload exceeds max {MAX_BODY_BYTES} bytes"
            if length == 0:
                return {}, None
            try:
                data = json.loads(self.rfile.read(length).decode("utf-8"))
            except Exception:
                return None, "Invalid JSON body"
            if not isinstance(data, dict):
                return None, "JSON body must be an object"
            return data, None

        def _send_html(self, status: int, content: bytes):
            self.send_response(status)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(content)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
            self.end_headers()
            self.wfile.write(content)

        def do_HEAD(self):
            path = self.path.split("?", 1)[0]
            if path in ("/", "/index.html", "/api/health"):
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8" if path in ("/", "/index.html") else "application/json; charset=utf-8")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.end_headers()
                return
            self.send_response(404)
            self.end_headers()

        def do_OPTIONS(self):
            self._send_json(200, {"ok": True})

        def do_GET(self):
            path = self.path.split("?", 1)[0]
            if path in ("/", "/index.html"):
                html_path = BASE_DIR / "mcp_sentinel_preview.html"
                if html_path.is_file():
                    return self._send_html(200, html_path.read_bytes())
                return self._send_json(
                    200,
                    {
                        "service": "mcp-sentinel-live-api",
                        "status": "ok",
                        "endpoints": {
                            "GET": ["/api/health", "/api/alerts", "/api/audit", "/api/spy"],
                            "POST": ["/api/token", "/api/evaluate", "/api/verify-logs", "/api/reset-rate-limit"],
                        },
                    },
                )

            if path == "/api/health":
                with ctx.lock:
                    payload = {
                        "status": "ok",
                        "service": "mcp-sentinel-live-api",
                        "version": "4.0.0",
                        "security": {
                            "admin_auth": "bearer_required" if admin_token else "open_demo",
                            "token_issuer_enabled": not disable_demo_token,
                        },
                        "storage": {
                            "logs": ctx.log_backend,
                            "rate_limit": ctx.rate_limit_backend,
                        },
                        "rate_limit": {"max_requests": ctx.max_requests, "window_seconds": ctx.window_seconds},
                        "trusted_agents": list(TRUSTED_AGENTS.keys()),
                        "orders": list(ORDER_OWNERS.keys()),
                        "spy_count": read_spy_count(ctx.spy_file),
                        "chains": {
                            "audit_log": _chain_summary(ctx.audit_log),
                            "siem_alerts": _chain_summary(ctx.siem_log),
                        },
                    }
                return self._send_json(200, payload)

            if path == "/api/alerts":
                if not self._require_admin():
                    return
                with ctx.lock:
                    rows = _read_jsonl(ctx.siem_log)
                return self._send_json(200, {"count": len(rows), "alerts": rows})

            if path == "/api/audit":
                if not self._require_admin():
                    return
                with ctx.lock:
                    rows = _read_jsonl(ctx.audit_log)
                return self._send_json(200, {"count": len(rows), "entries": rows})

            if path == "/api/spy":
                if not self._require_admin():
                    return
                with ctx.lock:
                    cnt = read_spy_count(ctx.spy_file)
                return self._send_json(200, {"count": cnt})

            return self._send_json(404, {"error": f"Unknown endpoint: {path}"})

        def do_POST(self):
            path = self.path.split("?", 1)[0]
            body, err = self._read_json_body()
            if err:
                return self._send_json(400, {"error": err})

            if path == "/api/token":
                if disable_demo_token:
                    return self._send_json(
                        403,
                        {"error": "Token issuer disabled (MCP_DISABLE_DEMO_TOKEN=true). Use an external OAuth2/OIDC provider."},
                    )
                if not self._allow_token_issue():
                    return self._send_json(429, {"error": "Rate limit exceeded for /api/token"})
                agent_id = str(body.get("agent_id", "")).strip()
                if not agent_id:
                    return self._send_json(400, {"error": "agent_id is required"})
                try:
                    ttl = min(3600, max(10, int(body.get("ttl_seconds", 300))))
                except (TypeError, ValueError):
                    return self._send_json(400, {"error": "ttl_seconds must be an integer"})
                token = issue_agent_token(agent_id, ctx.signing_secret, ttl_seconds=ttl)
                return self._send_json(200, {"agent_id": agent_id, "ttl_seconds": ttl, "token": token})

            if path == "/api/evaluate":
                agent_id = str(body.get("agent_id", "")).strip()
                tool_name = str(body.get("tool_name", "")).strip()
                order_id = str(body.get("order_id", "")).strip()
                if not agent_id or not tool_name or not order_id:
                    return self._send_json(400, {"error": "agent_id, tool_name, and order_id are required"})
                auth_header = (self.headers.get("Authorization") or "").strip()
                bearer_token = auth_header[7:].strip() if auth_header.lower().startswith("bearer ") else None
                auth_token = body.get("auth_token") or bearer_token
                try:
                    res = ctx.evaluate_sync(
                        agent_id=agent_id,
                        tool_name=tool_name,
                        order_id=order_id,
                        auth_token=auth_token,
                        claimed_account=body.get("claimed_account"),
                        claimed_role=body.get("claimed_role"),
                        tamper=bool(body.get("tamper", False)),
                    )
                except Exception as exc:
                    return self._send_json(500, {"error": f"Gateway evaluation failed: {exc}"})
                return self._send_json(200, res)

            if path == "/api/verify-logs":
                with ctx.lock:
                    res = {
                        "audit_log": _chain_summary(ctx.audit_log),
                        "siem_alerts": _chain_summary(ctx.siem_log),
                    }
                ok_all = res["audit_log"]["ok"] and res["siem_alerts"]["ok"]
                return self._send_json(200 if ok_all else 409, {"ok": ok_all, "chains": res})

            if path == "/api/reset-rate-limit":
                if not self._require_admin():
                    return
                with ctx.lock:
                    ctx.rate_limiter.reset()
                return self._send_json(200, {"ok": True, "message": "SQLite rate limiter reset"})

            return self._send_json(404, {"error": f"Unknown endpoint: {path}"})

    return Handler


def create_api_server(
    host: str,
    port: int,
    ctx: SentinelApiContext,
    cert_file: Path = None,
    key_file: Path = None,
) -> ThreadingHTTPServer:
    if (cert_file or key_file) and not (cert_file and key_file):
        raise ValueError("Both --cert and --key are required to enable TLS/HTTPS")
    server = ThreadingHTTPServer((host, port), make_handler(ctx))
    if cert_file and key_file:
        ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ssl_ctx.load_cert_chain(certfile=str(cert_file), keyfile=str(key_file))
        server.socket = ssl_ctx.wrap_socket(server.socket, server_side=True)
    return server


def main():
    parser = argparse.ArgumentParser(description="MCP-Sentinel v4.0 Local Live API Bridge (HTTP / Optional TLS)")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8787)
    parser.add_argument("--data-dir", default=os.environ.get("MCP_DATA_DIR"), help="Directory for persistent SQLite DB, spy & log files")
    parser.add_argument("--cert", default=None, help="Optional TLS certificate PEM file for HTTPS")
    parser.add_argument("--key", default=None, help="Optional TLS private key PEM file for HTTPS")
    args = parser.parse_args()

    secret = get_demo_signing_secret()
    if args.data_dir:
        dd = Path(args.data_dir)
        dd.mkdir(parents=True, exist_ok=True)
        ctx = SentinelApiContext(
            signing_secret=secret,
            audit_log=dd / "mcp_audit_log.jsonl",
            siem_log=dd / "siem_alerts.jsonl",
            spy_file=dd / "server_invocations.json",
            rate_db=dd / "rate_limit_state.db",
        )
    else:
        ctx = SentinelApiContext(signing_secret=secret)
    cert_p = Path(args.cert) if args.cert else None
    key_p = Path(args.key) if args.key else None
    server = create_api_server(args.host, args.port, ctx, cert_file=cert_p, key_file=key_p)

    scheme = "https" if cert_p else "http"
    print(f"MCP-Sentinel Live API listening on {scheme}://{args.host}:{args.port}")
    print(f"Base dir: {BASE_DIR}")
    print("WARNING: Local demo/test bridge only. Do NOT expose /api/token to the public internet.")
    print("Endpoints: GET /api/health, /api/alerts, /api/audit, /api/spy")
    print("           POST /api/token, /api/evaluate, /api/verify-logs, /api/reset-rate-limit")
    print("Press Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nLive API server stopped.")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
