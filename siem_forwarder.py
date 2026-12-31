"""
MCP-Sentinel — SIEM HTTP Forwarder & Local Ingestion Collector (Stdlib Only)

Demonstrates the real Splunk HEC / Microsoft Sentinel / Elastic Log Ingestion pattern:
  1. --serve    Runs an isolated HTTP collector (--host 127.0.0.1 --port 8765)
                that checks Bearer ingestion token + SHA-256 entry_hash before storing.
  2. --send     Reads local siem_alerts.jsonl and POSTs each alert over HTTP JSON
                to --endpoint (works with this collector OR any real HTTP SIEM webhook).

Honest label: Running on 127.0.0.1 simulates an off-host SIEM server locally.
In production, point --endpoint to a separate HTTPS SIEM host (Splunk / Sentinel / Wazuh)
with a secret token loaded from environment variable MCP_SIEM_TOKEN.
"""

import argparse
import hashlib
import hmac
import json
import os
import sys
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DEFAULT_ALERTS_FILE = BASE_DIR / "siem_alerts.jsonl"
DEFAULT_STORE_FILE = BASE_DIR / "siem_receiver" / "received_alerts.jsonl"
DEFAULT_ENDPOINT = "http://127.0.0.1:8765/ingest"


def _compute_entry_hash(obj: dict) -> str:
    body = {k: v for k, v in obj.items() if k != "entry_hash"}
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def make_handler(expected_token: str, store_path: Path):
    """Create an HTTP handler class with Bearer auth and SHA-256 integrity checks."""

    class SiemIngestHandler(BaseHTTPRequestHandler):
        def _reply(self, code: int, body: dict):
            raw = json.dumps(body).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_POST(self):
            if self.path != "/ingest":
                return self._reply(404, {"error": "Endpoint not found"})

            auth = self.headers.get("Authorization", "")
            prefix = "Bearer "
            if not auth.startswith(prefix):
                return self._reply(401, {"error": "Missing Bearer token"})
            provided = auth[len(prefix):]
            if not hmac.compare_digest(provided, expected_token):
                return self._reply(401, {"error": "Invalid ingestion token"})

            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length)
            try:
                alert = json.loads(raw.decode("utf-8"))
                if not isinstance(alert, dict):
                    raise ValueError("JSON object required")
            except Exception:
                return self._reply(400, {"error": "Invalid JSON alert payload"})

            recorded = alert.get("entry_hash")
            if not recorded or not hmac.compare_digest(recorded, _compute_entry_hash(alert)):
                return self._reply(400, {"error": "Alert entry_hash mismatch (tampered payload rejected)"})

            store_path.parent.mkdir(parents=True, exist_ok=True)
            with store_path.open("a", encoding="utf-8") as f:
                f.write(json.dumps(alert) + "\n")

            return self._reply(200, {"status": "ingested", "alert_id": alert.get("alert_id")})

        def log_message(self, format, *args):
            # Keep collector stdout clean and predictable
            return

    return SiemIngestHandler


def create_server(host: str, port: int, token: str, store_path: Path) -> HTTPServer:
    return HTTPServer((host, port), make_handler(token, Path(store_path)))


def forward_alerts(alerts_file: Path, endpoint: str, token: str, timeout: float = 5.0) -> dict:
    """POST every alert from alerts_file to an HTTP SIEM ingestion endpoint."""
    path = Path(alerts_file)
    if not path.exists():
        raise FileNotFoundError(f"Alerts file missing: {path}")

    lines = [ln.strip() for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    sent = 0
    failed = 0
    details = []

    for ln in lines:
        req = urllib.request.Request(
            endpoint,
            data=ln.encode("utf-8"),
            method="POST",
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {token}",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                body = json.loads(resp.read().decode("utf-8"))
                sent += 1
                details.append({"status": resp.status, "alert_id": body.get("alert_id")})
        except urllib.error.HTTPError as exc:
            failed += 1
            details.append({"status": exc.code, "error": exc.reason})
        except urllib.error.URLError as exc:
            failed += 1
            details.append({"status": 0, "error": str(exc.reason)})

    return {"total": len(lines), "sent": sent, "failed": failed, "details": details}


def main():
    parser = argparse.ArgumentParser(description="MCP-Sentinel SIEM HTTP Forwarder & Local Collector")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--serve", action="store_true", help="Start local SIEM HTTP collector")
    group.add_argument("--send", action="store_true", help="Forward siem_alerts.jsonl to SIEM endpoint")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--endpoint", default=DEFAULT_ENDPOINT)
    parser.add_argument("--alerts-file", default=str(DEFAULT_ALERTS_FILE))
    parser.add_argument("--store-file", default=str(DEFAULT_STORE_FILE))
    parser.add_argument("--token", default=os.environ.get("MCP_SIEM_TOKEN", "demo-siem-ingest-token"))
    args = parser.parse_args()

    if args.serve:
        server = create_server(args.host, args.port, args.token, Path(args.store_file))
        print(f"SIEM Collector listening on http://{args.host}:{args.port}/ingest")
        print(f"Storing verified alerts in: {args.store_file}")
        print("Press Ctrl+C to stop.")
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            print("\nSIEM Collector stopped.")
        finally:
            server.server_close()
    else:
        res = forward_alerts(Path(args.alerts_file), args.endpoint, args.token)
        print(f"Forwarded {res['sent']}/{res['total']} alerts to {args.endpoint} (failed={res['failed']})")
        if res["failed"]:
            for d in res["details"]:
                if d.get("status") != 200:
                    print("  ERROR:", d)
            sys.exit(1)


if __name__ == "__main__":
    main()
