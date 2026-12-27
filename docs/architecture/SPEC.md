# Argus — Phased Refactor & Migration Spec

**Starting State:** branch `style/ui-premium` @ `32130ca` (existing ReconX + ThreatLens + React SPA platform; **not** greenfield).  
**Related Specs:** `docs/AUDIT_AND_GAP_REPORT.md`, `docs/architecture/CONSTRAINTS.md`, `docs/architecture/DESIGN.md`, `docs/planning/wazuh-parity-plan.md`.

### Phase Completion Status (2026-12-27, branch `style/ui-premium`)

| Phase | Status | Notes |
|---|---|---|
| **Phase 0** — Config, Auth & Baseline | **Complete** | ReconX token auth + `/healthz`, internal Docker network, Redis `--requirepass`, `arq` JSON serializer, fail-closed `prod` startup secrets, synced `.env.example`, CI hygiene (`--metrics=off` on Python & Go Semgrep, `go vet`, `npm run typecheck`, Trivy on both images). |
| **Phase 1** — Schema, Normalization & Ingestion | **Complete** *(Wazuh agent deferred)* | Retention TTL purge (`rawstore` + DB rows), Alembic `0016_ocsf_and_dlq.py`, authenticated HTTP/JSON + Syslog RFC 5424/3164 ingest & DLQ, Postgres integration tests (`TL_INTEGRATION=1`). Endpoint agent daemon remains explicitly deferred per user instruction. |
| **Phase 2** — Threat Intel Hardening | **Complete** | Shared Go SSRF guard (`internal/netguard`), bounded alert retry (`alerts.retry_failed`, up to 3 attempts) + failure-safe SIEM cursor, IOC revocation exports (`false_positive`/`expired`/`revoked`), in-app MISP v3.0 hub + optional self-hosted stack. |
| **Phase 3** — Detection & Correlation | **Complete** | Positive/negative fixture corpus for Sigma (all 7 families + Splunk/KQL/Lucene), Suricata, YARA, and Wazuh (`tests/test_detection_fixtures.py`); scheduled 5-min OCSF sliding-window correlation (`worker.evaluate_correlation`); rule provenance/TP-FP stats & audited suppressions (`/api/v1/detections/{stats,suppressions,suppress}`). |
| **Phase 4** — SOC UI/UX & Visualization | **Complete** *(ECharts/Cytoscape optional)* | Obsidian Slate & Emerald WCAG AA+ tokens, `tabular-nums`, route-level `React.lazy` (`202 kB` gzipped main chunk), `VirtualTriage` windowing for 4,000+ rows, compact density + `j`/`k`/`p`/`Enter`/`Escape`/`/` triage, 1-click `JourneyDrawer` enrichment/evidence pivot, upgraded `web/e2e/smoke.mjs` with optional authenticated + contrast checks. |
| **Phase 5** — Verification, Self-Pentest & CI Gates | **Complete** *(live Docker loadtest pending daemon)* | `ruff`, `mypy`, `bandit`, `pytest`, `go vet`/`go test`, `npm run typecheck`/`build`/`audit`, `semgrep --metrics=off`, `trivy fs`, and `gitleaks` verified; live Compose/Playwright/Postgres runs require Docker Desktop running. |

Every phase must land as small, incremental, test-backed PRs preserving existing API contracts and user data.

---

## Phase 0 — Config Cleanup, Security Quick-Fixes & Baseline

**Goal:** Close the Go/Python seam vulnerabilities, eliminate fail-open config defaults, and establish a clean green baseline across Python, Go, Web, and CI.

- **0.1 ReconX engine auth (`F-01`):** Remove token disclosure from `GET /api/config` (`internal/cli/serve.go:129-132`). Inject `RECONX_API_TOKEN` via env, enforce `Authorization: Bearer` / `X-ReconX-Token` with constant-time comparison on all routes except unauthenticated `/healthz`, and update `threatlens/src/threatlens/recon.py` + Docker healthcheck.
- **0.2 Compose isolation & Redis auth (`F-03`):** Add internal-only Docker network for `db`, `redis`, `reconx`; enable Redis `--requirepass`; preserve existing `RECONX_*` env edits in `threatlens/docker-compose.yml`; add container memory limits.
- **0.3 `arq` JSON serializer (`F-06`):** Replace default `pickle` serializer in `api/app.py:108` and `worker.py:190-221` with JSON serializer.
- **0.4 Fail-closed startup secrets:** In `threatlens/src/threatlens/session.py:34-38` and `settings.py`, refuse startup when `TL_ENV=prod` and `TL_SECRET_KEY` is missing/short or `TL_SSO_MOCK=true`.
- **0.5 `.env.example` & CI hygiene:** Sync all key names (no secret values) into `threatlens/.env.example`. Add `--metrics=off` to `.github/workflows/threatlens.yml:75`, add `go vet ./...` to `build.yml`, and scan `argus-reconx` with Trivy in CI.
- **0.6 Baseline verification:** Confirm `uv run pytest`, `ruff`, `mypy`, `go test ./...`, `npm run typecheck`, `npm run build` all pass on the new baseline.

**Exit Criteria:** Zero Critical/High findings on Go/Python seam, unauthenticated calls to `reconx:8787` return `401`, `TL_ENV=prod` fails closed without secrets, CI passes with `--metrics=off`.

---

## Phase 1 — Schema, Normalization & Ingestion Reliability

**Goal:** Bound disk/DB growth and prepare clean OCSF-aligned foundations for host/SIEM log ingestion.

- **1.1 Retention & purge jobs (`F-17`):** Add scheduled worker job to prune `raw_documents` (both DB rows and orphaned gzip blobs in `rawstore.py`), `connector_runs`, and `enrichments` beyond configurable TTLs; add append-only/archive policy for `audit_log`.
- **1.2 OCSF envelope migration:** Add reversible Alembic migration (`0016_*`) introducing OCSF-mapped event/finding schema (`class_uid`, `category_uid`, `severity_id`, UTC `event_ts`, UTC `ingest_ts`, immutable `raw_ref`/`raw_sha256`, `tlp`, tenant-ready `org_id`).
- **1.3 Parse DLQ & ingestion endpoint:** Build authenticated HTTP/JSON batch ingestion endpoint with backpressure, schema validation, and a dead-letter queue table (`ingest_dlq`) for malformed payloads — paired with Syslog/agent ingestion work tracked in `docs/planning/wazuh-parity-plan.md`.
- **1.4 Postgres integration coverage:** Expand `TL_INTEGRATION=1` test coverage for retention, partitioning, and OCSF queries.

**Exit Criteria:** Retention job verified on synthetic aging data; parser fixtures cover valid, malformed, timezone-skewed, and duplicate events; DLQ captures 100% of bad payloads without retry loops.

---

## Phase 2 — Threat Intel Hardening

**Goal:** Eliminate silent staleness, missed alerts, and Go-side SSRF exposure across TIP/recon workflows.

- **2.1 Go SSRF guard (`F-02`):** Implement shared safe `DialContext` blocking private, loopback, link-local, CGNAT, multicast, and cloud metadata IPs across `internal/monitor/notify.go` and active modules (`crawler`, `httprobe`, `jsanalysis`, `tls`), with explicit opt-in override only for authorized active target scopes.
- **2.2 Reliable alerting & SIEM cursors:** Replace at-most-once delivery in `threatlens/src/threatlens/share/alerts.py` with bounded exponential retry + failure log; fix `integrations.py` cursor advancement so failed items are retried instead of skipped.
- **2.3 IOC revocation & lifecycle:** Emit revocation/removal updates to blocklist/TAXII/SIEM exports when indicators expire or enter the allowlist.
- **2.4 Feed/provider key & quota hygiene:** Surface stale/rate-limited/skipped feed status cleanly in UI and Prometheus/structured metrics.

**Exit Criteria:** SSRF unit tests block all private/metadata/redirect bypasses in Go; alert retry tests prove transient 5xx recovery; expired IOCs disappear from downstream exports within one cycle.

---

## Phase 3 — Detection & Correlation Engine Upgrade

**Goal:** Turn generated IOC rules into a testable, versioned detection suite with real-time correlation foundations.

- **3.1 Detection fixture corpus:** Add positive (true-positive) and negative (benign/allowlisted) fixture tests for every Sigma, Suricata, YARA, and Wazuh rule emitted by `detect/rules.py`.
- **3.2 `pySigma` validation gate:** Assert clean conversion across Splunk SPL, Sentinel KQL, and Elastic Lucene with zero runtime network downloads (per ADR 0020).
- **3.3 Sliding-window correlation (MVP):** Add stateful correlation evaluator over OCSF events with configurable time windows, entity grouping, ATT&CK mapping, and alert deduplication keys.
- **3.4 Rule provenance & tuning:** Track hit rates, false-positive verdicts, and analyst suppression rules tied to `audit_log`.

**Exit Criteria:** 100% of emitted rules pass engine syntax + positive/negative fixture checks; correlation alerts deduplicate deterministically under replay.

---

## Phase 4 — SOC UI/UX & Visualization Overhaul

**Goal:** Upgrade existing React UI toward a high-density `#080B09` / `#22C55E` SOC command center without breaking existing working flows or light-mode support until approved.

- **4.1 Design tokens & typography:** Introduce SOC dark command-center tokens in `web/src/index.css` behind theme toggle / approval (preserving `Matte Rich` until signed off). Enforce `tabular-nums` on all numeric/IP/timestamp columns.
- **4.2 Peak-density alert triage:** Virtualize `DataTable.tsx` for 4,000+ rows, add compact density mode, keyboard navigation (`j`/`k`/`Enter`/`Escape`/`/`), and single-key verdict/case actions.
- **4.3 1-click evidence pivot:** Extend `JourneyDrawer.tsx` to pivot directly from alert → timeline → raw JSON/log payload + enrichment snapshot.
- **4.4 Charts & graphs:** Add route-level `React.lazy` splitting; evaluate **Apache ECharts 6.x** for dense time-series/heatmaps and **Cytoscape.js** to replace manual SVG graph layout in `InfraGraph.tsx`.
- **4.5 Playwright E2E regression suite:** Cover login, RBAC/TLP isolation, peak-density scrolling, keyboard triage, and zero console/CSP errors.

**Exit Criteria:** 4,000-row table scrolls smoothly with zero frame drops; Playwright suite passes in dark mode with zero WCAG contrast failures on text/controls.

---

## Phase 5 — Load Testing, Self-Pentest, CI Gates & SOAR

**Goal:** Prove resilience under load, verify security posture end-to-end, and prepare safe automated response playbooks.

- **5.1 Load & memory testing:** Benchmark ingestion, search, dashboard API, and 4,000-alert UI against `docs/architecture/CONSTRAINTS.md` targets inside laptop RAM budget.
- **5.2 Full self-pentest:** Execute `.agents/rules/pentest-and-release-gate.md` (Semgrep `--metrics=off`, `gitleaks`, `trivy`, SSRF/IDOR/RBAC/TLP/prompt-injection checks).
- **5.3 CI hardening:** Enforce required checks across Python, Go, Web, Trivy (both images), SBOM, and Playwright smoke.
- **5.4 SOAR / playbooks (opt-in):** Keep monitor-first + dual-admin enforcement model from blocklist (`blocking.py`) for any automated containment actions.
