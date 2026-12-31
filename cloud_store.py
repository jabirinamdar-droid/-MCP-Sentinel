"""
MCP-Sentinel v4.0 — Optional Cloud Persistence Adapters (Supabase Postgres & Upstash Redis)

Automatically activates when DATABASE_URL and/or REDIS_URL are configured in the
environment. Falls back cleanly to local JSONL files + SQLite when unset so
local development and unit tests continue to work with zero external services.
"""

import json
import sys
import time
import uuid
from pathlib import Path


class RedisRateLimiter:
    """Distributed sliding-window rate limiter backed by Redis (e.g., Upstash Free)."""

    def __init__(self, redis_url: str, max_requests: int = 4, window_seconds: float = 60.0, key_prefix: str = "sentinel:rl:"):
        import redis  # optional dependency

        self.redis_url = redis_url
        self.max_requests = int(max_requests)
        self.window_seconds = float(window_seconds)
        self.key_prefix = key_prefix
        self.client = redis.Redis.from_url(redis_url, decode_responses=True, socket_timeout=5)
        self.client.ping()

    def _key(self, agent_id: str) -> str:
        return f"{self.key_prefix}{agent_id}"

    def reset(self):
        keys = list(self.client.scan_iter(match=f"{self.key_prefix}*"))
        if keys:
            self.client.delete(*keys)

    def allow(self, agent_id: str, now: float = None) -> tuple[bool, int]:
        ts = time.time() if now is None else float(now)
        cutoff = ts - self.window_seconds
        key = self._key(agent_id)
        pipe = self.client.pipeline()
        pipe.zremrangebyscore(key, 0, cutoff)
        pipe.zcard(key)
        _, count = pipe.execute()
        count = int(count)
        if count >= self.max_requests:
            return False, count
        member = f"{ts}:{uuid.uuid4().hex[:8]}"
        pipe = self.client.pipeline()
        pipe.zadd(key, {member: ts})
        pipe.expire(key, max(60, int(self.window_seconds) + 10))
        pipe.execute()
        return True, count + 1


class PostgresLogStore:
    """Persistent JSONL mirror backed by PostgreSQL (e.g., Supabase Free)."""

    def __init__(self, database_url: str):
        import psycopg  # optional dependency

        self._psycopg = psycopg
        self.database_url = database_url
        self._init_schema()

    def _connect(self):
        return self._psycopg.connect(self.database_url, connect_timeout=8)

    def _init_schema(self):
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    CREATE TABLE IF NOT EXISTS sentinel_logs (
                        stream TEXT NOT NULL,
                        seq INTEGER NOT NULL,
                        payload JSONB NOT NULL,
                        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                        PRIMARY KEY (stream, seq)
                    )
                    """
                )
            conn.commit()

    def restore_jsonl(self, stream: str, target_path: Path) -> int:
        """Restore local JSONL file from Postgres if missing/empty after container restart."""
        if target_path.exists() and target_path.stat().st_size > 0:
            return 0
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT payload FROM sentinel_logs WHERE stream = %s ORDER BY seq ASC",
                    (stream,),
                )
                rows = cur.fetchall()
        if not rows:
            return 0
        target_path.parent.mkdir(parents=True, exist_ok=True)
        with target_path.open("w", encoding="utf-8") as fh:
            for (payload,) in rows:
                fh.write(json.dumps(payload, ensure_ascii=False) + "\n")
        return len(rows)

    def sync_jsonl(self, stream: str, source_path: Path) -> int:
        """Persist any new JSONL lines from local file to Postgres (idempotent by seq)."""
        if not source_path.exists():
            return 0
        lines = [ln for ln in source_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
        if not lines:
            return 0
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT COALESCE(MAX(seq), 0) FROM sentinel_logs WHERE stream = %s",
                    (stream,),
                )
                last_seq = int(cur.fetchone()[0])
                inserted = 0
                for idx in range(last_seq, len(lines)):
                    try:
                        payload = json.loads(lines[idx])
                    except Exception:
                        continue
                    cur.execute(
                        """
                        INSERT INTO sentinel_logs (stream, seq, payload)
                        VALUES (%s, %s, %s::jsonb)
                        ON CONFLICT (stream, seq) DO NOTHING
                        """,
                        (stream, idx + 1, json.dumps(payload, ensure_ascii=False)),
                    )
                    inserted += 1
            conn.commit()
        return inserted


def init_cloud_rate_limiter(redis_url: str, fallback_factory, max_requests: int, window_seconds: float):
    """Return (limiter, backend_name). Uses Redis if REDIS_URL works, else SQLite fallback."""
    url = (redis_url or "").strip()
    if url:
        try:
            rl = RedisRateLimiter(url, max_requests=max_requests, window_seconds=window_seconds)
            return rl, "redis"
        except Exception as exc:
            sys.stderr.write(f"[cloud-store] Redis unavailable, falling back to SQLite: {exc}\n")
    return fallback_factory(), "sqlite"


def init_postgres_log_store(database_url: str) -> tuple[PostgresLogStore | None, str]:
    """Return (store_or_None, backend_name). Uses Postgres if DATABASE_URL works."""
    url = (database_url or "").strip()
    if url:
        try:
            store = PostgresLogStore(url)
            return store, "postgres"
        except Exception as exc:
            sys.stderr.write(f"[cloud-store] Postgres unavailable, falling back to local JSONL: {exc}\n")
    return None, "jsonl_file"
