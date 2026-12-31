"""
MCP-Sentinel v2.0 — Tool-Definition & Server Code Integrity Checker (SHA-256)

Checks TWO integrity layers before any tool call runs:
  1. Tool metadata fingerprint (canonical JSON of name + description + input_schema)
  2. Local MCP server file SHA-256 (catches hidden code edits even when metadata is unchanged)

Security governance rules:
  1. Baseline approval is ALWAYS EXPLICIT (never auto-updates silently at runtime).
  2. Every explicit approval logs a diff record (previous -> new hash, approver, timestamp)
     to baseline_history.jsonl for auditability.
  3. If baseline is missing/unreadable or any hash differs, the gateway fails closed (BLOCK).
  4. Honest limits:
     - Harmless metadata or whitespace/comment edits in the server file will also trigger a BLOCK.
     - Local file hashing protects only server scripts controlled by the gateway host,
       not remote third-party servers.
"""

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

DEFAULT_BASELINE_FILE = Path(__file__).with_name("approved_baseline.json")


def canonical_tool_payload(name, description, input_schema):
    """Build a deterministic canonical JSON string for the checked tool fields."""
    payload = {
        "name": name,
        "description": description,
        "input_schema": input_schema,
    }
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def compute_tool_fingerprint(name, description, input_schema):
    """Return the 64-character lowercase SHA-256 hex fingerprint of a tool definition."""
    canonical = canonical_tool_payload(name, description, input_schema)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def compute_file_sha256(file_path):
    """Return the 64-character lowercase SHA-256 hex digest of a local file's exact bytes."""
    path = Path(file_path)
    digest = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def load_baseline_document(baseline_file=None):
    """Load full baseline JSON document. Returns (doc_dict, error_reason)."""
    path = Path(baseline_file) if baseline_file else DEFAULT_BASELINE_FILE
    if not path.exists():
        return None, f"Baseline file missing: {path.name} (explicit approval required)"
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict) or not isinstance(raw.get("tools"), dict):
            return None, "Baseline file format invalid ('tools' mapping missing)"
        return raw, None
    except (json.JSONDecodeError, OSError) as exc:
        return None, f"Baseline file unreadable: {exc}"


def load_approved_baseline(baseline_file=None):
    """Backward-compatible loader returning (tools_dict, error_reason)."""
    raw, err = load_baseline_document(baseline_file)
    if err is not None:
        return None, err
    return raw["tools"], None


def diff_baseline(tools_by_name, server_file=None, baseline_file=None):
    """Compute a human-readable diff between current live artifacts and approved baseline.

    Never modifies approved_baseline.json.
    """
    raw, _err = load_baseline_document(baseline_file)
    old_tools = raw.get("tools", {}) if raw else {}
    old_files = raw.get("server_files", {}) if raw else {}

    changes = {"tools": {}, "server_files": {}}
    for name, meta in tools_by_name.items():
        new_fp = compute_tool_fingerprint(name, meta["description"], meta["input_schema"])
        prev_fp = old_tools.get(name, {}).get("sha256") if isinstance(old_tools.get(name), dict) else None
        if prev_fp is None:
            status = "ADDED"
        elif prev_fp == new_fp:
            status = "UNCHANGED"
        else:
            status = "CHANGED"
        changes["tools"][name] = {"status": status, "previous_sha256": prev_fp, "new_sha256": new_fp}

    if server_file is not None:
        sf_path = Path(server_file)
        if sf_path.exists():
            new_fp = compute_file_sha256(sf_path)
            prev_fp = old_files.get(sf_path.name, {}).get("sha256") if isinstance(old_files.get(sf_path.name), dict) else None
            if prev_fp is None:
                status = "ADDED"
            elif prev_fp == new_fp:
                status = "UNCHANGED"
            else:
                status = "CHANGED"
            changes["server_files"][sf_path.name] = {
                "status": status,
                "previous_sha256": prev_fp,
                "new_sha256": new_fp,
            }

    return changes


def save_approved_baseline(
    tools_by_name,
    baseline_file=None,
    approved_by="Jabir Inamdar",
    server_file=None,
    history_file=None,
    reason="Explicit human review and approval",
):
    """Explicitly save reviewed tool + optional local server file fingerprints.

    Also appends an immutable approval record to baseline_history.jsonl.
    """
    path = Path(baseline_file) if baseline_file else DEFAULT_BASELINE_FILE
    hist_path = Path(history_file) if history_file else path.with_name("baseline_history.jsonl")

    diff = diff_baseline(tools_by_name, server_file=server_file, baseline_file=path)

    existing_tools = {}
    existing_files = {}
    if path.exists():
        try:
            old_raw = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(old_raw.get("tools"), dict):
                existing_tools = old_raw["tools"]
            if isinstance(old_raw.get("server_files"), dict):
                existing_files = old_raw["server_files"]
        except (json.JSONDecodeError, OSError):
            existing_tools = {}
            existing_files = {}

    approved_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    for name, info in diff["tools"].items():
        existing_tools[name] = {
            "sha256": info["new_sha256"],
            "approved_at": approved_at,
            "approved_by": approved_by,
        }

    for fname, info in diff["server_files"].items():
        existing_files[fname] = {
            "sha256": info["new_sha256"],
            "approved_at": approved_at,
            "approved_by": approved_by,
        }

    data = {
        "schema_version": 2,
        "checked_fields": ["name", "description", "input_schema"],
        "server_files": existing_files,
        "tools": existing_tools,
    }
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")

    history_entry = {
        "approved_at": approved_at,
        "approved_by": approved_by,
        "reason": reason,
        "tool_changes": diff["tools"],
        "server_file_changes": diff["server_files"],
    }
    with hist_path.open("a", encoding="utf-8") as f:
        f.write(json.dumps(history_entry) + "\n")

    return data


def verify_tool_definition(name, description, input_schema, baseline_file=None):
    """Compare observed tool definition metadata against the approved SHA-256 baseline."""
    observed = compute_tool_fingerprint(name, description, input_schema)
    baseline, err = load_approved_baseline(baseline_file)
    if err is not None:
        return {
            "ok": False,
            "observed_sha256": observed,
            "approved_sha256": None,
            "reason": err,
        }

    record = baseline.get(name)
    if not isinstance(record, dict) or not record.get("sha256"):
        return {
            "ok": False,
            "observed_sha256": observed,
            "approved_sha256": None,
            "reason": f"No approved SHA-256 baseline for tool '{name}'",
        }

    approved = record["sha256"]
    if observed != approved:
        return {
            "ok": False,
            "observed_sha256": observed,
            "approved_sha256": approved,
            "reason": (
                f"Tool-definition integrity mismatch for '{name}' "
                f"(observed={observed[:12]}..., approved={approved[:12]}...)"
            ),
        }

    return {
        "ok": True,
        "observed_sha256": observed,
        "approved_sha256": approved,
        "reason": "Tool-definition SHA-256 matches approved baseline",
    }


def verify_server_file_integrity(server_file, baseline_file=None):
    """Compare live local MCP server script bytes against the approved SHA-256 baseline.

    Closes the blind spot where hidden server code changes while tool metadata stays unchanged.
    """
    sf_path = Path(server_file)
    if not sf_path.exists():
        return {
            "ok": False,
            "observed_sha256": None,
            "approved_sha256": None,
            "reason": f"Server file missing: {sf_path.name}",
        }

    observed = compute_file_sha256(sf_path)
    doc, err = load_baseline_document(baseline_file)
    if err is not None:
        return {
            "ok": False,
            "observed_sha256": observed,
            "approved_sha256": None,
            "reason": err,
        }

    server_files = doc.get("server_files")
    if not isinstance(server_files, dict):
        return {
            "ok": False,
            "observed_sha256": observed,
            "approved_sha256": None,
            "reason": f"No approved server_files baseline recorded for '{sf_path.name}'",
        }

    record = server_files.get(sf_path.name)
    if not isinstance(record, dict) or not record.get("sha256"):
        return {
            "ok": False,
            "observed_sha256": observed,
            "approved_sha256": None,
            "reason": f"No approved SHA-256 baseline for server file '{sf_path.name}'",
        }

    approved = record["sha256"]
    if observed != approved:
        return {
            "ok": False,
            "observed_sha256": observed,
            "approved_sha256": approved,
            "reason": (
                f"Server file integrity mismatch for '{sf_path.name}' "
                f"(observed={observed[:12]}..., approved={approved[:12]}...)"
            ),
        }

    return {
        "ok": True,
        "observed_sha256": observed,
        "approved_sha256": approved,
        "reason": f"Server file SHA-256 matches approved baseline ({sf_path.name})",
    }
