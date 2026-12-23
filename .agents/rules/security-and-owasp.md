---
trigger: glob
globs:
  - "threatlens/src/threatlens/**"
  - "threatlens/docker-compose.yml"
  - "threatlens/Dockerfile"
  - "threatlens/.env.example"
  - "internal/**"
  - "cmd/**"
  - "deploy/**"
  - ".github/workflows/**"
description: OWASP Top 10:2025, SSRF, secrets, auth/RBAC, container hardening, and Go/Python seam security rules for Argus.
---

# Security & OWASP Top 10:2025 Rules

## Critical Repo-Specific Guardrails
1. **Fail-Closed Startup & Secrets:**
   - Never fall back to ephemeral/default secrets in `prod` (fix `threatlens/src/threatlens/session.py:34-38` — missing `TL_SECRET_KEY` breaks multi-worker sessions across `WEB_CONCURRENCY=2`).
   - Require non-empty, strong credentials for PostgreSQL, Redis, and the Go/Python engine seam; keep `TL_SSO_MOCK=false` outside dev/test.
   - Never commit `.env`, keys, or scan outputs (`reports/`). Keep `.env.example` synced with key *names* only (blank/placeholder values). Never print raw secret values in logs, errors, or docs.
2. **Go / Python Seam (`internal/cli/serve.go` ↔ `threatlens/recon.py`):**
   - Never expose engine bearer tokens via unauthenticated HTTP (`handleConfig` at `internal/cli/serve.go:129-132`). Inject a shared secret via environment and verify with constant-time comparison (`subtle.ConstantTimeCompare`).
   - Keep `reconx` on an internal-only Docker network with no published ports.
3. **SSRF Defense Everywhere:**
   - Python outbound calls MUST go through `threatlens/src/threatlens/net/http.py` (`SafeHttp` + `net/guard.py` connect-time IP checks, redirect re-checks, response-size caps).
   - Go outbound calls (`internal/monitor/notify.go`, `internal/modules/crawler`, `httprobe`, `jsanalysis`, `tls`) MUST dial through a private/loopback/link-local/metadata-blocking `DialContext` unless explicitly allowlisted for authorized internal targets.
4. **Queue & Deserialization Safety:**
   - Never leave `arq` on default `pickle` serialization (`api/app.py:108`, `worker.py:190-221`) or unauthenticated Redis. Use `requirepass` + JSON serializer.
   - Never use `yaml.load`, `eval`, `exec`, `shell=True`, or dynamic SQL string interpolation.
5. **Auth, RBAC, TLP & Audit:**
   - Enforce minimum role (`viewer` < `analyst` < `admin`), CSRF `same_origin` check on state changes, and `tlp.py` clearance checks on every read/write/export/search endpoint.
   - Enforce explicit object/owner checks (prevent IDOR) on cases, saved searches, API keys, and scans.
   - Write immutable `audit_log` entries for auth changes, active scans, blocklist enforcement, key changes, and AI approvals.
6. **AI Prompt-Injection Isolation (`threatlens/src/threatlens/ai.py`):**
   - Treat all logs, feeds, and pasted reports as untrusted data inside nonce-delimited user tags; never place them in system prompts; keep tools disabled; enforce strict JSON schema + grounding verification + human-in-the-loop approval; never send `TLP:RED`.
7. **HTTP Headers & Containers:**
   - Maintain strict `SECURITY_HEADERS` (`api/app.py:53-61`) and `APP_CSP` (`webapp.py:53-56`, no `unsafe-inline`/`unsafe-eval`).
   - Keep Dockerfiles non-root (`app` / `recon`), `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges: true`, and `127.0.0.1` port bindings.
8. **Static Analysis:** Always invoke Semgrep with `--metrics=off` (fix `.github/workflows/threatlens.yml:75`). Never use `--config auto`.
