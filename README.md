# MCP-Sentinel v4.0 (Hardened AI Security Gateway & SOC Console)

A defensive **pre-execution security gateway** for Model Context Protocol (MCP) tool calls, built in Python using the official **`mcp` 2.4.1 Python SDK**, Dockerized for **Render HTTPS** deployment, and equipped with hardened HTTP security controls.

> **Author:** Jabir Inamdar (TY B.Sc. Cyber Security)
> **Live Portal & API:** [`https://mcp-sentinel-m3vl.onrender.com`](https://mcp-sentinel-m3vl.onrender.com)
> **Live Health Check:** [`https://mcp-sentinel-m3vl.onrender.com/api/health`](https://mcp-sentinel-m3vl.onrender.com/api/health)
> **Status:** Complete **v4.0** — Verified (**`26/26`** automated tests passing across **6 suites**)
> **Data Notice:** Uses 100% synthetic sample data (`ACCT-A`, `ACCT-B`, `ORD-1001`, `ORD-1002`). Not an official government website.

---

## Architecture (7 Pre-Execution Checks + Hash-Chained Logs + Live API)

```text
+------------------+       +------------------------------------+       +----------------------+
| Browser / API    | HTTPS |     MCP-Sentinel Gateway v4.0      | stdio |   MCP Order Server   |
| Client (Portal   | ----> |  (live_api_server.py / gateway)    | ----> | (mcp_order_server.py)|
| or REST/REST API)|       |                                    |       |  Official MCP 2.4.1  |
+------------------+       | 1. HMAC-SHA256 Token Auth          |       |  - get_order_status  |
                           | 2. Trusted Identity (policy.json)  |       |  - cancel_order      |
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
```

---

## Live API Endpoints (`live_api_server.py`)

| Method | Endpoint | Auth Flag | Description |
| :--- | :--- | :---: | :--- |
| `GET` / `HEAD` | `/` | Public | Dark-theme MCP-Sentinel v4.0 SOC Portal UI |
| `GET` / `HEAD` | `/api/health` | Public | Live service status, version (`4.0.0`), security posture & chain summary |
| `GET` | `/api/alerts` | `MCP_ADMIN_TOKEN` | Hash-chained SIEM alerts JSON |
| `GET` | `/api/audit` | `MCP_ADMIN_TOKEN` | Hash-chained audit log entries |
| `GET` | `/api/spy` | `MCP_ADMIN_TOKEN` | Backend execution counter (proves blocked calls never reach server) |
| `POST` | `/api/token` | `MCP_DISABLE_DEMO_TOKEN` | Demo HMAC token issuer (per-IP rate-limited; disable in production) |
| `POST` | `/api/evaluate` | Bearer / body token | Evaluates a tool call through all 7 pre-execution security gates |
| `POST` | `/api/verify-logs` | Public | Re-verifies SHA-256 hash chains for audit & SIEM logs |
| `POST` | `/api/reset-rate-limit` | `MCP_ADMIN_TOKEN` | Resets SQLite sliding-window rate limiter |

### HTTP Security & Hardening Controls
- Non-root Docker runtime user (`sentinel`, UID `10001`)
- Timing-safe admin Bearer comparison (`hmac.compare_digest`)
- Per-IP sliding-window rate limit on `/api/token` (`MCP_TOKEN_RATE_MAX`, default `10/60s`)
- Response headers: `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Permissions-Policy: geolocation=(), microphone=(), camera=()`
- Secrets excluded via `.gitignore` (`.sentinel_secret`, `.env`, `rate_limit_state.db`, `siem_receiver/`)

---

## Verified Test Results (`26 / 26 OK` · 6 Suites)

| Test Suite | Tests | Result | What It Proves |
| :--- | :---: | :---: | :--- |
| `test_live_api.py` | `3` | **OK** | Live HTTP API ALLOW/BLOCK, forged token block, rate limit, validation, TLS guard |
| `test_siem_forwarder.py` | `3` | **OK** | Valid token `200` ingest, wrong token `401`, tampered hash `400` |
| `test_hardening.py` | `5` | **OK** | SQLite persistence across restarts, HMAC forgery/expiry, 1-char log tamper, fail-closed `policy.json` |
| `test_soc_controls.py` | `3` | **OK** | Sliding-window rate limit, severity tiers, `MCP-008` escalation |
| `test_mcp_sentinel.py` | `7` | **OK** | Tool metadata & hidden server code SHA-256, RBAC, multi-tenant E2E |
| `test_week1.py` | `5` | **OK** | Week 1 local authorization unit tests |
| **Total** | **`26`** | **`26 / 26 OK`** | **All 6 suites passing** |

---

## Quick Test (Live Render Cloud — Windows PowerShell)

```powershell
$base = "https://mcp-sentinel-m3vl.onrender.com"

# 1. Health Check
Invoke-RestMethod "$base/api/health"

# 2. Signed HMAC Token (when MCP_DISABLE_DEMO_TOKEN is not enabled)
$tok = (Invoke-RestMethod -Method Post "$base/api/token" -ContentType "application/json" `
  -Body '{"agent_id":"admin_agent_a"}').token

# 3. Valid Tool Call -> ALLOW
Invoke-RestMethod -Method Post "$base/api/evaluate" -ContentType "application/json" `
  -Body (@{agent_id="admin_agent_a"; tool_name="get_order_status"; order_id="ORD-1001"; auth_token=$tok} | ConvertTo-Json)

# 4. Unauthorized Tool -> BLOCK (spy_count stays unchanged!)
Invoke-RestMethod -Method Post "$base/api/evaluate" -ContentType "application/json" `
  -Body (@{agent_id="admin_agent_a"; tool_name="delete_order"; order_id="ORD-1001"; auth_token=$tok} | ConvertTo-Json)

# 5. SHA-256 Hash-Chain Integrity Check
Invoke-RestMethod -Method Post "$base/api/verify-logs" -ContentType "application/json" -Body '{}'
```

---

## Run Locally (Windows PowerShell)

```powershell
cd "C:\Users\ADMIN\OneDrive\Attachments\Desktop\MCP Sentinal"

# Start live API + Portal on http://127.0.0.1:8787
.\.venv\Scripts\python.exe live_api_server.py --port 8787

# Run all 6 test suites (26/26)
.\.venv\Scripts\python.exe -m unittest -v test_live_api.py test_siem_forwarder.py test_hardening.py test_soc_controls.py test_mcp_sentinel.py test_week1.py
```

### Environment Variables (see `.env.example`)
- `MCP_SENTINEL_SECRET` — Strong random HMAC signing secret
- `MCP_SIEM_TOKEN` — Bearer token for SIEM forwarding
- `MCP_DATA_DIR` — Persistent storage directory (e.g. `/data` in Docker)
- `MCP_ADMIN_TOKEN` *(recommended)* — Protects `/api/alerts`, `/api/audit`, `/api/spy`, and `/api/reset-rate-limit`
- `MCP_DISABLE_DEMO_TOKEN=true` *(recommended for public production)* — Disables `/api/token` (`403 Forbidden`)
- `MCP_TOKEN_RATE_MAX` *(optional, default `10`)* — Per-IP `/api/token` requests per 60s

---

## Production Upgrade Roadmap (Honest Limits)

1. **Identity Provider (OAuth2 / OIDC):** Replace `/api/token` HMAC helper with external IdP (`RS256`/`EdDSA` JWT or mTLS) via Okta, Azure AD, Auth0, or Clerk.
2. **Persistent Database & Cache:** Replace ephemeral Render Free-tier `/data` SQLite with managed **PostgreSQL** (Supabase / Render Postgres) and **Upstash Redis** for distributed rate limiting.
3. **Enterprise SIEM Forwarding:** Point `siem_forwarder.py` directly at live HTTPS **Splunk HEC** or **Microsoft Sentinel**.
4. **High-Traffic WSGI/ASGI Edge:** Place behind **FastAPI + Uvicorn/Gunicorn** and a reverse proxy / WAF (**Cloudflare** or **Nginx**) for DDoS protection and zero cold starts.
