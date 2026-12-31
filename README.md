# MCP-Sentinel v3.0 (Hardened SOC Edition)

A local, defensive **pre-execution security gateway** for Model Context Protocol (MCP) tool calls, built in Python using the official **`mcp` 2.4.1 Python SDK** and stdlib hardening controls (zero extra pip dependencies).

> **Author:** Jabir Inamdar (TY B.Sc. Cyber Security)
> **Status:** Complete v3.0 (Hardened SOC Edition) — Verified (**`23/23`** automated tests passing across 5 suites)
> **Data Notice:** 100% synthetic local demo data (`ACCT-A`, `ACCT-B`). Caller is accurately labeled as a **scripted client** (not a live LLM).

---

## Architecture (7 Pre-Execution Checks + Hash-Chained Logs + SIEM Forwarder)

```text
+------------------+       +------------------------------------+       +----------------------+
| Scripted Client  | ----> |     MCP-Sentinel Gateway v3.0      | ----> |   MCP Order Server   |
| (HMAC token +    |       |     (mcp_sentinel_gateway.py)      |       | (mcp_order_server.py)|
|  viewer/admin/   |       |                                    |       |  Official MCP 2.4.1  |
|  rogue agents)   |       | 1. HMAC-SHA256 Token Auth          |       |  - get_order_status  |
+------------------+       | 2. Trusted Identity (policy.json)  |       |  - cancel_order      |
                           | 3. SQLite Persistent Rate Limiter  |       |  [server spy file]   |
                           | 4. Multi-Tenant RBAC Allowlist     |       +----------------------+
                           | 5. Live Server File SHA-256        |
                           | 6. Tool Metadata SHA-256           |
                           | 7. Multi-Tenant Order Ownership    |
                           +------------------+-----------------+
                                              |
                        +---------------------+---------------------+
                        v                                           v
               mcp_audit_log.jsonl                          siem_alerts.jsonl
          (SHA-256 hash-chained log)              (Hash-chained SIEM + MITRE + MCP-008)
                                                                    |
                                                                    v  Bearer HTTP POST
                                                          siem_forwarder.py
                                                    (Splunk HEC / Sentinel pattern)
                                                                    |
                                                                    v
                                                  siem_receiver/received_alerts.jsonl
```

---

## Verified Test Results (`23 / 23 OK` · Server Spy Count: `3`)

| Test Suite | Tests | Result | What It Proves |
| :--- | :---: | :---: | :--- |
| `test_siem_forwarder.py` | `3` | **OK** | Valid token `200` ingest, wrong token `401`, tampered hash `400` |
| `test_hardening.py` | `5` | **OK** | SQLite persistence across restarts, HMAC forgery/expiry, 1-char log tamper, fail-closed `policy.json` |
| `test_soc_controls.py` | `3` | **OK** | Sliding-window rate limit, severity tiers, `MCP-008` escalation |
| `test_mcp_sentinel.py` | `7` | **OK** | Tool metadata & hidden server code SHA-256, RBAC, multi-tenant E2E |
| `test_week1.py` | `5` | **OK** | Week 1 local authorization unit tests |
| **Total** | **`23`** | **`23 / 23 OK`** | **All 5 suites passing** |

**Hash-Chain Proof (`--verify-logs`):**
- `[mcp_audit_log.jsonl] CHAIN VERIFIED: 10 entries intact`
- `[siem_alerts.jsonl] CHAIN VERIFIED: 8 entries intact`

---

## How to Run (Windows PowerShell)

```powershell
cd "C:\Users\ADMIN\OneDrive\Attachments\Desktop\MCP Sentinal"

# 1. Run the 10-case hardened SOC demo
.\.venv\Scripts\python.exe mcp_sentinel_gateway.py

# 2. Verify SHA-256 log chains (detects even 1-char tamper!)
.\.venv\Scripts\python.exe mcp_sentinel_gateway.py --verify-logs

# 3. Forward SIEM alerts (Window 1: collector | Window 2: sender)
.\.venv\Scripts\python.exe siem_forwarder.py --serve
.\.venv\Scripts\python.exe siem_forwarder.py --send

# 4. Run all 23 automated tests
.\.venv\Scripts\python.exe -m unittest -v test_siem_forwarder.py
.\.venv\Scripts\python.exe -m unittest -v test_hardening.py
.\.venv\Scripts\python.exe -m unittest -v test_soc_controls.py
.\.venv\Scripts\python.exe -m unittest -v test_mcp_sentinel.py
.\.venv\Scripts\python.exe -m unittest -v test_week1.py

# 5. Open the standalone Official Cyber Security Portal UI
Start-Process "C:\Users\ADMIN\OneDrive\Attachments\Desktop\MCP Sentinal\mcp_sentinel_preview.html"
```

---

## Honest Remaining Limits

1. **Localhost collector, not cloud SIEM:** `siem_forwarder.py` demonstrates the HTTP Bearer HEC pattern on `127.0.0.1:8765`; production points `--endpoint` at a separate HTTPS Splunk / Microsoft Sentinel / Wazuh host.
2. **Plain HTTP on localhost:** Production transport requires TLS/HTTPS.
3. **Symmetric demo HMAC secret:** Local signing uses `.sentinel_secret` / `MCP_SENTINEL_SECRET` (excluded by `.gitignore`); production uses asymmetric JWT (`RS256`/`EdDSA`) or mTLS from an Identity Provider.
4. **Remote vendor server internals:** Local SHA-256 checks `mcp_order_server.py` on disk; closed-source third-party remote servers cannot be hashed locally.
5. **Scripted client & standalone HTML UI:** Caller is a deterministic scripted client (not a live LLM), and `mcp_sentinel_preview.html` stays standalone for safe sharing.
