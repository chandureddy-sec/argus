# Argus — Audit & Gap Report

**Baseline:** branch `style/ui-premium` @ `32130ca` (2026-12-22) · read-only onboarding audit (no app code modified).  
**Updated:** 2026-12-27 — Phases 0–5 security hardening, OCSF/DLQ, Go SSRF guard, alert retry, detection fixture corpus & rule provenance, scheduled correlation, unified SAST Studio (Semgrep/Trivy/SonarQube), in-app MISP v3.0 hub, SOC UI virtualization/triage, and CI hygiene landed on `style/ui-premium` (see `docs/architecture/SPEC.md` status table; Wazuh Parity Phase 1 endpoint agent remains deferred).  
**Related prior docs:** `docs/audits/ARGUS_TECHNICAL_AUDIT.md` (2026-11-18, branch `feat/ws11-10-observability`), `docs/planning/wazuh-parity-plan.md` (0/300 points built).  
**Note on fixes already landed in `32130ca`:** collector exception backoff (`F-04`), unchanged/304 `last_seen` refresh (`F-05`), and deterministic injectable clock expiry (`F-15`) are **fixed** on this branch (`threatlens/src/threatlens/collect.py`, `jobs.py`, `tests/test_feedback.py`).

---

## 1. Feature Inventory (Real Status)

| Domain | Status | Evidence (actual paths) |
|---|---|---|
| **Log ingestion & collection** (Syslog, HTTP/JSON, agents, file upload, DLQ) | **Missing** | No Syslog listener, event-ingestion API, endpoint agent, or parse DLQ exists on this branch (`threatlens/src/threatlens/aed/` is empty; `bin/aed-agent` is an untracked binary from `aed/phase-1`). Only threat-feed polling & ReconX scan import exist. |
| **Parsing & normalization** (OCSF/ECS, dual UTC `event_ts`/`ingest_ts`, raw retention) | **Partial** | Threat-intel IOC extraction/normalization/defanging works (`threatlens/src/threatlens/ioc/`). Raw feed payloads are gzipped & SHA-256 verified (`rawstore.py`). No OCSF/ECS schema or event-time vs ingest-time split; no retention purge for raw payloads. |
| **Storage, indexing, partitioning & retention TTL** | **Partial** | PostgreSQL 16 (`models.py`, 40 tables; Alembic `0001`–`0015` incl. `0015_query_tuning.py`) + pure-Go SQLite (`internal/storage/sqlite.go`). No table partitioning and no automated retention/TTL purge job for `raw_documents`, `audit_log`, `connector_runs`, or `enrichments` (`F-17`). |
| **Threat Intel / TIP** (feeds, STIX/TAXII, MISP/VT/AbuseIPDB, dedup, scoring, TTL, TLP) | **Working** | 12+ feed connectors (`connectors/`), enrichers (`enrich/`), KB (`kb/`: NVD/KEV/EPSS/OSV/ATT&CK), 0–100 explainable scoring (`scoring/`), allowlist (`allowlist.py`), TLP enforcement (`tlp.py`), STIX 2.1 + read-only TAXII 2.1 + MISP/SIEM push (`share/`). **Gaps:** expired IOCs aren't revoked downstream; SIEM cursor skips failed items; alert delivery is at-most-once. |
| **Detection & correlation** (Sigma/`pySigma`, YARA, ATT&CK, sliding windows, alert dedup) | **Partial** | `detect/rules.py` generates Sigma (→ Splunk/KQL/Elastic via `pySigma >=1.5.1`), Suricata (`suricataparser`), YARA (`yara-python`), and native Wazuh XML + hunt library (`detect/hunts.yml`) + retro-hunt packs (`detect/retro.py`). **Missing:** real-time event streaming / sliding-window correlation engine over ingested host/network logs; positive/negative fixture corpus per rule. |
| **Auth, RBAC, multi-tenancy, sessions & audit logs** | **Partial** | Strong Python RBAC (`viewer` < `analyst` < `admin`), scrypt passwords, SHA-256 hashed API keys (`tl_`), TOTP 2FA (`totp.py`), `same_origin` CSRF, `audit_log` table. **Gaps:** no multi-tenancy; `session.py:34-38` falls back to per-process `_EPHEMERAL` if `TL_SECRET_KEY` is unset (breaks across `WEB_CONCURRENCY=2`); **Go ReconX engine has no real auth** (`internal/cli/serve.go:129-132`); `audit_log` lacks DB-level immutability/hash-chain. |
| **Frontend / SOC UI** | **Partial** | React 18 + TS + Vite + Tailwind + Recharts (`web/src/`, ~30 pages, dark/light `Matte Rich` tokens, `DataTable`, `ThreatMap`, `InfraGraph`, `JourneyDrawer`). **Gaps:** no table virtualization for 4,000+ alert triage density, no full keyboard triage workflow (`j`/`k`/verdict), no raw-log payload viewer, no ECharts/Cytoscape, **zero frontend/E2E tests**. |
| **AI/LLM features** | **Working** | `threatlens/src/threatlens/ai.py` implements strong prompt-injection isolation: off by default (`TL_AI_ENABLED=false`), nonce-delimited report tags, no tools, strict JSON schema, deterministic grounding check, `TLP:RED` hard block, SHA-256 fingerprints, human-in-the-loop approval. |

---

## 2. Keep / Fix / Refactor / Missing Matrix

| Action | Component / File Path | Severity | Effort | Concrete Reason |
|---|---|---|---|---|
| **Fix/Harden** | `internal/cli/serve.go:129-132` (`handleConfig`) | **Critical** | S | Hands out `s.token` via unauthenticated `GET /api/config`. Any caller on the Docker network can trigger active scans/monitors. Replace with env-injected shared secret + constant-time check. |
| **Fix/Harden** | `threatlens/docker-compose.yml` + `api/app.py:108` + `worker.py:190-221` | **High** | M | Flat Compose network, unauthenticated Redis, and `arq` default **pickle** deserialization (`F-03`, `F-06`). Segment `reconx` onto an internal network, add Redis password, switch `arq` to JSON serializer. |
| **Fix/Harden** | `internal/monitor/notify.go:16-25`, `internal/modules/{crawler,httprobe,jsanalysis,tls}/` | **High** | M | Outbound Go HTTP/TCP clients lack private/loopback/link-local/metadata SSRF blocking (`F-02`). Add shared safe `DialContext` matching Python `net/guard.py`. |
| **Fix/Harden** | `threatlens/src/threatlens/session.py:34-38` | **High** | S | Missing `TL_SECRET_KEY` silently falls back to per-process `_EPHEMERAL`, breaking sessions across `WEB_CONCURRENCY=2` and failing open in `prod`. Fail closed in `prod`; require explicit key. |
| **Fix/Harden** | `.github/workflows/threatlens.yml:75` | **Medium** | S | `uvx semgrep scan --config p/python --config p/secrets --error src` omits `--metrics=off`. Add `--metrics=off` and add Go Semgrep scan. |
| **Fix/Harden** | `threatlens/.env.example` | **Medium** | S | Lists only 4 keys (`POSTGRES_PASSWORD`, `TL_ENV`, `TL_LOG_LEVEL`, `TL_LOG_JSON`). Missing `TL_SECRET_KEY`, `REDIS_PASSWORD`, provider keys, and the new `RECONX_*` keys added to `docker-compose.yml`. |
| **Fix/Harden** | `threatlens/src/threatlens/rawstore.py` + `worker.py` | **Medium** | M | No retention/TTL purge for `raw_documents`, `connector_runs`, `enrichments`, or `audit_log` (`F-17`). Add scheduled purge + configurable retention days. |
| **Fix/Harden** | `threatlens/src/threatlens/share/{alerts,integrations}.py` | **Medium** | M | At-most-once alert delivery; SIEM cursor skips failed items; expired/allowlisted IOCs are never revoked downstream. Add retry queue/DLQ + revocation events. |
| **Refactor/Migrate** | `web/src/components/{DataTable,InfraGraph,AreaChartCard,BarChartCard}.tsx` & `web/src/index.css` | **Medium** | L | Add virtualization for 4,000-alert peak density, keyboard triage, 1-click raw-log pivot, and evaluate ECharts 6.x + Cytoscape.js + `#080B09`/`#22C55E` SOC tokens (see `docs/architecture/DESIGN.md`). |
| **Refactor/Migrate** | `threatlens/src/threatlens/models.py` + `threatlens/migrations/` | **Low** | L | Add OCSF-aligned event/finding envelope and partitioning strategy before introducing high-volume SIEM ingestion. |
| **Missing/Build New** | Host/log ingestion pipeline (Syslog, HTTP/JSON, endpoint agent, DLQ) | **Medium** | XL | Tracked in `docs/planning/wazuh-parity-plan.md` (0/300 points built). Build incrementally after Phase 0–2 hardening. |
| **Missing/Build New** | `web/` test suite + Postgres test coverage | **Medium** | M | Zero frontend unit/Playwright E2E tests; only ~8 of 535+ Python tests run against live PostgreSQL (`integration` marker). |
| **Keep as-is** | `threatlens/src/threatlens/net/{guard,http}.py` | — | — | Connect-time IP validation, redirect re-checking, decoded size cap, DNS-rebinding defense. |
| **Keep as-is** | `threatlens/src/threatlens/ai.py` | — | — | Exemplary prompt-injection isolation, grounding verification, TLP gating, human approval. |
| **Keep as-is** | `threatlens/src/threatlens/detect/rules.py` | — | — | Clean `pySigma` / Suricata / YARA / Wazuh generation with runtime validation. |
| **Keep as-is** | `threatlens/Dockerfile` & `deploy/reconx.Dockerfile` | — | — | Multi-stage builds, non-root users (`app`, `recon`), `read_only`, `cap_drop: [ALL]`, `no-new-privileges`. |

---

## 3. Configuration & Hygiene Checklist

- **`.env` / `.env.example`:**
  - `.env` is properly ignored (not tracked by Git). Local `.env` has strong `POSTGRES_PASSWORD` (43ch) and `TL_SECRET_KEY` (43ch), plus stale `AED_*` keys (`aed/phase-1` branch leftover) and `TL_ENV` set to a dev/placeholder value.
  - `.env.example` needs all required & optional key **names** documented with blank/placeholder values: `TL_SECRET_KEY`, `REDIS_PASSWORD`, `RECONX_API_TOKEN`, `RECONX_GITHUB_TOKEN`, `RECONX_URLSCAN_API_KEY`, `RECONX_CERTSPOTTER_API_KEY`, `TL_ABUSECH_AUTH_KEY`, `TL_OTX_API_KEY`, `TL_NVD_API_KEY`, `TL_ABUSEIPDB_API_KEY`, `TL_GREYNOISE_API_KEY`, `TL_VIRUSTOTAL_API_KEY`, `TL_URLSCAN_API_KEY`, `TL_AI_ENABLED`, `TL_AI_API_KEY`.
- **Docker / Compose (`threatlens/docker-compose.yml`):**
  - Uncommitted local edit adds `RECONX_GITHUB_TOKEN`, `RECONX_URLSCAN_API_KEY`, `RECONX_CERTSPOTTER_API_KEY` — preserve it!
  - Add isolated `internal: true` network for `reconx`, `db`, and `redis` (only `api` bridges external egress if needed, `worker` needs egress for feeds).
  - Add Redis `--requirepass` and wire `TL_REDIS_URL` with credentials.
  - Add `mem_limit` / `cpus` budgets for single-laptop operation.
  - Move `reconx` healthcheck off `/api/config` once auth is enforced (add dedicated `/healthz`).
- **CORS & Security Headers:**
  - No wildcard `CORSMiddleware` found (good — same-origin SPA served at `/app/`).
  - `SECURITY_HEADERS` (`api/app.py:53-61`) and strict `APP_CSP` (`webapp.py:53-56`) are properly configured. Verify `HSTS` is set at reverse proxy when exposed behind TLS.
- **Database & Retention:**
  - Enable scheduled retention jobs for `raw_documents` (disk + DB rows), `connector_runs`, `enrichments`, and archive/rotate `audit_log` (append-only trigger or hash chain).
- **CI Workflows (`.github/workflows/`):**
  - Add `--metrics=off` to Semgrep in `threatlens.yml:75`.
  - Add `go vet ./...` and Go Semgrep/govulncheck to `build.yml`.
  - Pin or audit GitHub Actions versions and verify `npm audit` + `trivy` run on `argus-reconx` image too (currently only `threatlens:ci` is Trivy-scanned).
- **Frontend Build (`web/vite.config.ts`):**
  - `sourcemap: false`, `base: "/app/"`, `chunkSizeWarningLimit: 900` — consider route-level `React.lazy` splitting to reduce initial JS chunk size.
- **Local Untracked Artifacts to Triage:**
  - Local untracked binaries (`bin/reconx.exe`, `bin/aed-agent`) are git-ignored; audit/research docs now live under `docs/audits/` and `docs/research/dns/`.
- Local agent tooling dirs (`.claude/`, `.codex/`, `.impeccable/`) are added to `.gitignore`.
- **Local CLI Tooling Gaps:**
  - `semgrep`, `gitleaks`, and `trivy` are not installed locally (present only in CI). Install only after user approval.
