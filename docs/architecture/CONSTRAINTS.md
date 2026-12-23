# Argus — Measurable Quality, Security & Resource Constraints

Targets calibrated for **single-host / laptop development** and production-ready self-hosting.

## 1. Security Gates (Hard Fail)
- **Semgrep (`--metrics=off`):** `0` Critical / High findings across `threatlens/src/`, `cmd/`, `internal/`, `pkg/`.
- **Gitleaks:** `0` leaked secrets in working tree or git history.
- **Trivy (both `threatlens` and `argus-reconx` images):** `0` Critical / High fixed CVEs (`--ignore-unfixed`).
- **Dependency audits:** `pip-audit` (only explicitly documented, unfixable exceptions like `PYSEC-2026-2447`) and `npm audit --omit=dev --audit-level=high` exit `0`.
- **Auth / Seam:** `100%` of non-health routes on both `api` and `reconx` reject unauthenticated requests (`401`/`403`).
- **SSRF:** `100%` of private/loopback/link-local/metadata test probes blocked in both Python `SafeHttp` and Go outbound clients.
- **TLP isolation:** `0` cross-TLP data leaks in API list/count/search/export/AI responses.
- **Startup config:** `TL_ENV=prod` refuses boot on missing/weak `TL_SECRET_KEY`, missing Redis auth, or `TL_SSO_MOCK=true`.

## 2. Correctness & Test Coverage
- **Python (`threatlens/`):** `pytest` 0 failures; maintain/grow line+branch coverage (baseline target `>= 75%` overall, `>= 90%` on `net/`, `auth.py`, `session.py`, `tlp.py`, `ai.py`).
- **Postgres integration:** Grow `TL_INTEGRATION=1` suite from ~8 tests to cover all migrations, retention purges, TLP queries, and OCSF ingestion paths.
- **Go (`cmd/`, `internal/`, `pkg/`):** `go test -race ./...` and `go vet ./...` pass 100%; add unit tests for `internal/dns` and Go SSRF dialer.
- **Detections:** `100%` of generated Sigma/Suricata/YARA/Wazuh rules pass engine validation + positive/negative fixtures.
- **Frontend (`web/`):** `tsc -b --noEmit` + `vite build` pass; add Playwright E2E covering auth, triage, and zero console/CSP errors.

## 3. Performance & Latency Targets (Local Docker Stack)
- **API health/readiness (`/readyz`):** p95 `< 50 ms`.
- **Cached IOC / dashboard reads:** `>= 200 req/s` across 2 uvicorn workers (matches existing `docker-compose.yml` baseline comment).
- **Alert/indicator list query (TLP-filtered, paginated):** p95 `< 250 ms` at 100k indicator rows; `< 500 ms` at 1M event rows (with indexes/partitioning).
- **UI peak-density triage table:** Render and scroll `4,000` loaded rows smoothly (`< 16 ms` frame budget via virtualization; interaction-to-next-paint `< 100 ms`).
- **Initial JS bundle:** Keep main chunk `< 500 KB` gzipped via route-level code splitting (`web/vite.config.ts`).

## 4. Laptop / Single-Host RAM Budget
| Container | Target Cap (idle / steady) | Hard Limit (`mem_limit`) |
|---|---|---|
| `db` (PostgreSQL 16) | 128–384 MB | 768 MB |
| `redis` (Redis 7) | 16–64 MB | 128 MB |
| `api` (FastAPI, 2 workers) | 150–300 MB | 512 MB |
| `worker` (arq + feeds/scoring) | 150–350 MB | 768 MB |
| `reconx` (Go engine) | 32–128 MB | 256 MB |
| **Total stack** | **~0.5–1.2 GB** | **<= 2.5 GB** |

## 5. Retention & Data Hygiene Defaults
- Raw feed documents (`rawstore.py`): default `90 days` (configurable), orphan-blob cleanup on every purge cycle.
- `connector_runs` / `enrichments`: default `90 days`.
- `audit_log`: minimum `365 days` (append-only, archive before purge).
- Future SIEM `events`: hot `30 days` (partitioned), warm/compressed archive configurable.

## 6. Agent Context & Token Hygiene
- Root `AGENTS.md`: `< 8 KB` (hard cap `24,000` bytes).
- Always-on rules budget: well under `20,000` tokens (keep detailed domain guidance in `model_decision` / `glob` / `manual` rules).
- Semgrep invocations: ALWAYS `--metrics=off`, NEVER `--config auto`.
