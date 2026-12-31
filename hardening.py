"""
MCP-Sentinel v3.0 — Hardening Module (Stdlib Only — Zero Extra Dependencies)

Resolves 4 real v2.1 architectural weaknesses:
  1. PersistentRateLimiter — SQLite-backed sliding-window counter (survives restarts).
  2. HMAC Token Auth       — Constant-time HMAC-SHA256 signed agent tokens with expiry
                             (stops caller-spoofed bare agent_id strings).
  3. HashChainedLogger     — Tamper-evident SHA-256 log chain (prev_hash -> entry_hash)
                             with verify_log_chain() to catch even 1-char edits.
  4. External policy.json  — Fail-closed JSON loader for agents, RBAC roles, and limits.

Honest limits (not faked locally):
  - Local script hashing cannot inspect remote third-party MCP servers.
  - True log immutability requires shipping logs off-host to a remote SIEM.
  - Production token signing should use asymmetric JWT (RS256/EdDSA) or mTLS from an IdP.
"""

import base64
import hashlib
import hmac
import json
import os
import sqlite3
import time
from pathlib import Path

GENESIS_HASH = "0" * 64
DEFAULT_POLICY_FILE = Path(__file__).with_name("policy.json")


# ---------------------------------------------------------------------------
# 1. External Policy Loader (Fail-Closed)
# ---------------------------------------------------------------------------
def load_policy(policy_file: Path = DEFAULT_POLICY_FILE) -> dict:
    """Load and validate external policy.json. Raises ValueError if invalid/missing."""
    path = Path(policy_file)
    if not path.exists():
        raise ValueError(f"Policy file missing: {path.name} (fail-closed)")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError) as exc:
        raise ValueError(f"Policy file unreadable: {exc}") from exc

    required = ("trusted_agents", "role_permissions", "order_owners", "rate_limit")
    for key in required:
        if key not in data or not isinstance(data[key], dict):
            raise ValueError(f"Policy file invalid: missing dict '{key}'")
    return data


# ---------------------------------------------------------------------------
# 2. HMAC-SHA256 Signed Agent Tokens (Constant-Time Verification)
# ---------------------------------------------------------------------------
def _b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64d(txt: str) -> bytes:
    pad = "=" * (-len(txt) % 4)
    return base64.urlsafe_b64decode(txt + pad)


def issue_agent_token(agent_id: str, secret: str, ttl_seconds: int = 300, now: float = None) -> str:
    """Issue a compact signed token: base64(payload).base64(hmac_sha256)."""
    ts = int(time.time() if now is None else now)
    payload = {"sub": agent_id, "iat": ts, "exp": ts + int(ttl_seconds)}
    payload_bytes = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    sig = hmac.new(secret.encode("utf-8"), payload_bytes, hashlib.sha256).digest()
    return f"{_b64e(payload_bytes)}.{_b64e(sig)}"


def verify_agent_token(token: str, secret: str, now: float = None) -> tuple[bool, str | None, str]:
    """Verify HMAC signature and expiry. Returns (ok, agent_id, reason)."""
    if not token or not isinstance(token, str) or "." not in token:
        return False, None, "Missing or malformed agent token"
    parts = token.split(".")
    if len(parts) != 2:
        return False, None, "Malformed agent token structure"
    try:
        payload_bytes = _b64d(parts[0])
        provided_sig = _b64d(parts[1])
    except Exception:
        return False, None, "Invalid base64 encoding in agent token"

    expected_sig = hmac.new(secret.encode("utf-8"), payload_bytes, hashlib.sha256).digest()
    if not hmac.compare_digest(provided_sig, expected_sig):
        return False, None, "Agent token signature invalid (possible forgery)"

    try:
        payload = json.loads(payload_bytes.decode("utf-8"))
    except Exception:
        return False, None, "Corrupted token payload"

    agent_id = payload.get("sub")
    exp = payload.get("exp")
    if not agent_id or not isinstance(exp, (int, float)):
        return False, None, "Token payload missing 'sub' or 'exp'"

    ts = time.time() if now is None else now
    if ts > exp:
        return False, None, "Agent token expired"

    return True, str(agent_id), "Token signature and expiry verified"


def get_demo_signing_secret(secret_file: Path = None) -> str:
    """Read signing secret from env var MCP_SENTINEL_SECRET, or local .secret key file."""
    env_val = os.environ.get("MCP_SENTINEL_SECRET")
    if env_val:
        return env_val
    path = Path(secret_file) if secret_file else Path(__file__).with_name(".sentinel_secret")
    if path.exists():
        return path.read_text(encoding="utf-8").strip()
    key = base64.urlsafe_b64encode(os.urandom(32)).decode("ascii")
    path.write_text(key + "\n", encoding="utf-8")
    return key


# ---------------------------------------------------------------------------
# 3. Persistent SQLite Sliding-Window Rate Limiter (Survives Restarts)
# ---------------------------------------------------------------------------
class PersistentRateLimiter:
    """SQLite-backed sliding-window rate limiter keyed by verified agent_id."""

    def __init__(self, db_path: Path, max_requests: int = 4, window_seconds: float = 60.0):
        self.db_path = Path(db_path)
        self.max_requests = int(max_requests)
        self.window_seconds = float(window_seconds)
        self._init_db()

    def _init_db(self):
        conn = sqlite3.connect(self.db_path)
        try:
            conn.execute(
                "CREATE TABLE IF NOT EXISTS hits (agent_id TEXT NOT NULL, ts REAL NOT NULL)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_hits_agent_ts ON hits(agent_id, ts)"
            )
            conn.commit()
        finally:
            conn.close()

    def reset(self):
        conn = sqlite3.connect(self.db_path)
        try:
            conn.execute("DELETE FROM hits")
            conn.commit()
        finally:
            conn.close()

    def allow(self, agent_id: str, now: float = None) -> tuple[bool, int]:
        ts = time.time() if now is None else float(now)
        cutoff = ts - self.window_seconds
        conn = sqlite3.connect(self.db_path)
        try:
            conn.execute("DELETE FROM hits WHERE agent_id = ? AND ts <= ?", (agent_id, cutoff))
            count = conn.execute("SELECT COUNT(*) FROM hits WHERE agent_id = ?", (agent_id,)).fetchone()[0]
            if count >= self.max_requests:
                conn.commit()
                return False, int(count)
            conn.execute("INSERT INTO hits(agent_id, ts) VALUES (?, ?)", (agent_id, ts))
            conn.commit()
            return True, int(count + 1)
        finally:
            conn.close()


# ---------------------------------------------------------------------------
# 4. Tamper-Evident Hash-Chained JSONL Logging
# ---------------------------------------------------------------------------
def _entry_digest(entry_without_hash: dict) -> str:
    canonical = json.dumps(entry_without_hash, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _last_hash(log_file: Path) -> str:
    if not log_file.exists():
        return GENESIS_HASH
    lines = [ln.strip() for ln in log_file.read_text(encoding="utf-8").splitlines() if ln.strip()]
    if not lines:
        return GENESIS_HASH
    try:
        last = json.loads(lines[-1])
        return last.get("entry_hash", GENESIS_HASH)
    except json.JSONDecodeError:
        return GENESIS_HASH


def append_chained_entry(log_file: Path, payload: dict) -> dict:
    """Append a JSON line chained to the previous entry's SHA-256 hash."""
    path = Path(log_file)
    record = dict(payload)
    record["prev_hash"] = _last_hash(path)
    record["entry_hash"] = _entry_digest(record)
    with path.open("a", encoding="utf-8") as f:
        f.write(json.dumps(record) + "\n")
    return record


def verify_log_chain(log_file: Path) -> tuple[bool, int, str]:
    """Verify the entire SHA-256 chain of a JSONL log file.

    Returns (ok, entries_checked, message).
    """
    path = Path(log_file)
    if not path.exists():
        return False, 0, f"Log file missing: {path.name}"
    lines = [ln.strip() for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    expected_prev = GENESIS_HASH
    for idx, line in enumerate(lines, start=1):
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            return False, idx - 1, f"TAMPERED at line {idx}: invalid JSON"

        recorded_hash = obj.get("entry_hash")
        recorded_prev = obj.get("prev_hash")
        if not recorded_hash or not recorded_prev:
            return False, idx - 1, f"TAMPERED at line {idx}: missing chain hash fields"
        if recorded_prev != expected_prev:
            return False, idx - 1, f"TAMPERED at line {idx}: broken prev_hash link"

        body = {k: v for k, v in obj.items() if k != "entry_hash"}
        recomputed = _entry_digest(body)
        if not hmac.compare_digest(recorded_hash, recomputed):
            return False, idx - 1, f"TAMPERED at line {idx}: entry_hash mismatch (content edited!)"

        expected_prev = recorded_hash

    return True, len(lines), f"CHAIN VERIFIED: {len(lines)} entries intact"
