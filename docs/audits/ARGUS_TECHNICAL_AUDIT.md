# ARGUS Technical Audit (read-only)

- **Date:** 2026-11-18
- **Auditor:** Claude (lead), with six read-only ECC sub-audits. Every High finding was re-verified by the lead against the code. No Critical findings were found.
- **Branch audited:** `feat/ws11-10-observability` @ `e00ce0b`. This is the most complete branch: it contains `main`, `chore/phase9-hardening` and WS11-10.
- **Google DoH (PR #1):** read from `feat/google-dns-doh` via `git show`/`git diff`, without switching branches.
- **Write scope:** this file is the only file created or edited. No commits, pushes, branch switches, installs, migrations, scans or external calls were made.

---

## 0. Environment record (Step 0)

### 0.1 `git status` / `git branch` (captured before any work)

```
On branch feat/ws11-10-observability
Untracked files:
	threatlens/DNS/
nothing added to commit but untracked files present

  aed/phase-1
  chore/phase9-hardening
  feat/google-dns-doh
  feat/intel-phase3
  feat/osint-sources
  feat/threatlens
* feat/ws11-10-observability
  main
  matte-theme
  style/ui-premium
  ti-palette
  ui-premium
  remotes/origin/{HEAD->main, aed/phase-1, chore/phase9-hardening, feat/google-dns-doh, main, style/ui-premium}
```

Additional git facts, verified read-only with the git CLI:

- `main` is **1 commit ahead** of `origin/main` (`git rev-list --left-right --count main...origin/main` gives `1 0`). That commit is unpushed.
- `git log main..chore/phase9-hardening` lists 7 commits. They include `08417d6` (SSRF-guard NAT64 handling) and `6d1caad` (worker heartbeat).
- `main..feat/ws11-10-observability` holds 10 commits.
- `git branch --no-merged main` lists: `chore/phase9-hardening`, `feat/google-dns-doh`, `feat/ws11-10-observability`, `style/ui-premium`, `ui-premium`.

Existing changes were preserved. The only untracked item, `threatlens/DNS/`, was read but not touched. At the end of the audit, `git status --porcelain` shows only `?? threatlens/DNS/` plus this report.

### 0.2 Instructions and context read

- **Read:**
  - `README.md`, `PRODUCT.md`, `docs/README.md`, `docs/RECONX.md`
  - `threatlens/README.md`, `threatlens/PLAN.md`, `threatlens/docs/{THREAT_MODEL,AED,OBSERVABILITY,PROGRESS}.md`
  - ADR 0001, 0014 and 0016, and the text of the architecture SVG
  - The untracked `threatlens/DNS/ARGUS_DNS_Intelligence_Complete_Research.md`
  - The external tracker `~/.gstack/projects/chandureddy-sec-argus/tracker/TRACKER.md`
- **CLAUDE.md:** there is no repo-level `CLAUDE.md`. The user-level CLAUDE.md points at the tracker.
- **Tracker not updated (deliberate):** the tracker's standing rule says "update after any Argus work". This audit's hard rule ("ONLY file you may create or edit is `ARGUS_TECHNICAL_AUDIT.md`") takes precedence, so the tracker was **not** updated. See §10.

### 0.3 ECC agents and skills used (installed only; nothing installed)

| Sub-audit | Installed agent | Scope (disjoint) | Result |
|---|---|---|---|
| API and auth security | `ecc:security-reviewer` | `net/`, auth, session, users, totp, vault, tlp, webapp, argus_*, recon_api, api/*, aed/*, compose/Dockerfile | 20 findings, none High |
| TI pipeline | `ecc:python-reviewer` | connectors, collect, ioc, enrich, kb, scoring, share, worker, jobs, blocking, allowlist, ai, products | 25 findings, 2 High |
| Go / ReconX / DNS | `ecc:go-reviewer` | `cmd/`, `internal/`, `pkg/`, DoH branch | 25 findings, 3 High |
| Database | `ecc:database-reviewer` | migrations, models, query modules, Go SQLite | 16 findings, 2 High (downgraded by lead) |
| Frontend | `ecc:typescript-reviewer` | `web/` | 12 findings, none High |
| Architecture / CI | `ecc:architect` | docs, compose, Dockerfiles, CI, lockfiles, entry points | 15 findings, 1 High |

**Lead re-verification.** The lead re-checked each of these by reading the cited lines: GO-1, GO-2, GO-3, ARCH-1, TI-1, TI-2, DB-1, DB-2, SEC-PY-2 and SEC-PY-5.

**Corrections and downgrades:**

- **ARCH-5** claimed `main` "has the known SSRF bypass". This is **wrong**. Diffing `08417d6` shows the guard on `main` is *stricter*: it blocks all NAT64 and IPv4-mapped addresses. The fix restores availability on DNS64 hosts, so `main` is missing a reliability fix, not a security fix. Downgraded to Low (F-60).
- **DB-1 and DB-2:** downgraded from High to Medium. The impact is real but its timing is unmeasured.
- **GO-2:** downgraded to Medium. The Python API strips `nmap_args` (`recon_api.py:112-121`), so it is only reachable through F-01.
- **FE-2:** downgraded to Low. The CSP `script-src 'self'` blocks execution of `javascript:` URLs.

---

## 1. Executive summary

1. **Shape.** Argus has four parts:
   - a **Python modular monolith** (FastAPI API, arq worker and Alembic, in one image);
   - a **Go ReconX scan engine**, run as an internal service;
   - a **React SPA**;
   - an opt-in lab **AED gateway and agent**.

   The shape fits a single-maintainer, self-hosted tool. No rewrite is warranted.
2. **The Python side is security-mature.**
   - The SSRF guard checks addresses at connect time, re-checks every redirect hop, and caps decoded response size.
   - TLP is enforced everywhere. API keys are hashed, passwords use scrypt, and CSRF is checked via `Sec-Fetch-Site`.
   - The CSP is strict.
   - No SQL injection, pickle use in app code, `yaml.load` or `|safe` was found.
3. **The weak point is the Go/Python seam.**
   - The ReconX engine has **no real authentication**: `GET /api/config` hands out the token (F-01).
   - Its active modules and webhooks have **no private-address guard** (F-02).
   - The compose network is **flat**, Redis is **unauthenticated**, and arq deserializes **pickle** (F-03, F-06).
   - The opt-in AED gateway inherits **the full `.env`** (F-03).
4. **Threat-intel correctness risks.**
   - A parser exception skips the failure handling, so the source is re-fetched **about every minute** (F-04).
   - Unchanged feeds (HTTP 304 or same hash) never refresh `last_seen`, so **live indicators silently expire** (F-05).
   - Alerts are delivered at most once. The SIEM cursor skips failed items. Expired IOCs are never revoked downstream.
5. **Tests.** All of these were executed:
   - Go: 33 packages pass and `go vet` is clean.
   - Web typecheck passes.
   - Python: **803 passed, 2 failed**. The 2 failures are date-dependent clock time bombs (F-15).

   Coverage gaps:
   - Only **8 of 535** test functions run on Postgres.
   - There are **no frontend or e2e tests**.
   - `internal/dns` has **no tests**.
6. **No retention.** Nothing purges raw feed documents, audit rows, run rows or enrichment rows (F-17).
7. **Next milestone (P0):** engine authentication, network segmentation, Redis auth and a JSON serializer, then the two collector correctness fixes. All are small changes inside the existing design.

---

## 2. Scope and coverage ledger

**Not reviewed at all:**
- `DESIGN.md` (UI design)
- `brand/`, `.agents/`, `.codex/`, `.impeccable/`, `.gstack/`
- `threatlens/.env` (deliberately not opened)
- Git-ignored local data: `reports/`, `cache/`, `bin/`, `reconx.exe`

| Directory / area | Coverage | Notes |
|---|---|---|
| `threatlens/src/threatlens/net/` | **Fully** | Lead and security agent |
| `auth.py`, `session.py`, `users.py`, `totp.py`, `vault.py`, `tlp.py`, `internal.py`, `webapp.py`, `recon.py`, `recon_api.py`, `respcache.py`, `pdf.py`, `products/render.py`, `settings.py`, `argus_api.py` | **Fully** | |
| `api/app.py`, `api/aed_api.py`, `api/cases.py`, `api/share.py`, `api/produce.py`, `aed/gateway.py`, `aed/config.py`, `aed_admin.py` | **Fully** | |
| `api/blocks.py`, `api/v1.py`, `api/enrich.py`, `api/assets.py`, `api/detect.py`, `api/kb.py`, `api/catalog.py` | Sampled | Every route's auth dependency checked by script |
| `argus_views.py`, `argus_intel.py`, `verify.py`, `cases.py` | Sampled | |
| `aed/certs.py`, `enroll.py`, `install.py`, `redact.py`, `events.py`, `serve.py` | Sampled | `aed/detect.py` not reviewed |
| `ioc/*`, `collect.py`, `worker.py`, `jobs.py`, `intake.py`, `rawstore.py`, `blocking.py`, `allowlist.py`, `health.py`, `logs.py`, `db.py`, `connectors/*`, `scoring/model.py`, `scoring/store.py`, `scoring/feedback.py`, `share/select.py`, `share/sinks.py`, `products/store.py`, `enrich/quota.py` | **Fully** | |
| `share/integrations.py`, `share/alerts.py`, `ai.py`, `enrich/service.py`, `kb/epss.py`, `kb/nvd.py`, `lookalike.py`, `catalog.py`, `detect/retro.py`, `detect/rules.py`, `obs.py` | Sampled | |
| `share/export.py`, `share/sightings.py`, `share/stix.py`, `share/taxii.py`, `enrich/{base,crtsh,dns,rdap,reputation,ripestat}.py`, `kb/{attack,graph,ids,link,osv,vulns,base}.py`, `ai_eval.py`, `assets.py` (partly via DB agent), `profile.py`, `products/build.py`, `detect/{attack,hunts}.py`, `dashboard.py`, `cli.py`, `scoring/{config,vulns}.py` | **Not reviewed** (grep only) | Coverage gap. The exception-tuple (F-04) and size-bound (F-25) patterns may recur here |
| `threatlens/migrations/` | Sampled | 0015 read fully. 0001–0014 grep only; all have `downgrade()` |
| `models.py` | Sampled | All tables, constraints and indexes |
| `threatlens/tests/` | Inventory plus targeted reads | |
| `internal/cli/serve.go`, `serve_monitor.go`, `authorize.go`, `active_pipeline.go`, `nmap.go`, `pipeline_run.go` | **Fully** | Lead and Go agent |
| `internal/modules/{nmap,httprobe,portscan}`, `internal/target`, `internal/dns`, `internal/intel/{dnspolicy,email,network}.go`, `internal/monitor/{runner,notify}.go`, `internal/keystore/keystore.go`, `internal/providers/{httpretry,provider}.go`, `internal/aed/agent/*`, `cmd/aed-agent/*`, `internal/config`, `go.mod`, `deploy/reconx.Dockerfile` | **Fully** | |
| `internal/modules/{crawler,jsanalysis,tls,apicapture}`, `internal/intel/{providers,build}.go`, `internal/monitor/store.go`, `internal/storage/sqlite.go`, `internal/report/{html,intel_html,geo}.go`, `internal/history` | Sampled | |
| `internal/intel/{classify,certs,cvedb,internetdb,routing}.go`, `internal/monitor/alerts.go`, `internal/orchestrator`, `normalize`, `archive`, `correlate`, `threatlens` (Go), `ui`, `whois`, `enrich`, individual `internal/providers/*`, `pkg/models`, `go.sum` | **Not reviewed** (grep only) | Coverage gap. History/diff correctness unverified |
| `web/src/lib/api.ts`, `lib/ioc.ts`, `lib/text.ts`, `package.json`, `package-lock.json` (grep), `vite.config.ts`, `index.html` | Fully or sampled | |
| `web/src/pages/*` | Sampled via grep and snippets | Login, Job, ScanView and Settings read in part |
| `App.tsx`, `Assistant.tsx`, `Monitors`, `Feeds`, `Integrations`, `InfraGraph`, `ThreatMap` | **Not reviewed** beyond grep | |
| `docker-compose.yml`, both Dockerfiles, `.github/workflows/*`, `.pre-commit-config.yaml`, `pyproject.toml`, `uv.lock` (hashes and versions), `.gitignore`, `Makefile`, `tl.cmd`, `start.sh` (part) | **Fully** | |

---

## 3. Architecture: intended vs actual

### 3.1 Intended (per `README.md:40-61`, `THREAT_MODEL.md:14-23`, ADR 0001/0014)

- Browser and API-key clients talk to the FastAPI API on `127.0.0.1:8000`.
- The arq worker collects feeds through an SSRF-guarded client. API and worker write to Postgres.
- The API drives an internal-only Go ReconX engine, and the worker imports its reports.
- Provider lookups are TLP-filtered. AI is optional.
- AED is a separate lab gateway behind an mTLS terminator.
- "Every outbound request goes through one client that refuses private addresses" (`README.md:154-155`).

### 3.2 Actual data flow (from compose, Dockerfiles and entry points)

```mermaid
flowchart LR
  subgraph Clients
    B["Browser: Argus SPA (/app)"]
    T["Firewalls / SIEM / scripts<br/>/api/v1 API key, /feeds/{token}, TAXII"]
    CLI["reconx CLI (host, standalone)"]
    LAB["Lab VMs: aed-agent (Go)"]
  end
  subgraph Host["Docker host: ONE flat compose network (no networks: key)"]
    API["api: FastAPI x2 workers<br/>SPA, REST, SSE relay, AI assistant<br/>127.0.0.1:8000"]
    W["worker: arq cron + jobs<br/>collect, enrich, score, products,<br/>alerts, integrations, lookalikes, import_recon_reports"]
    MIG["migrate: alembic (one-shot)"]
    RX["reconx engine (Go) :8787 (not published)<br/>in-memory jobs, monitor scheduler, webhooks,<br/>HTML/MD/CSV/GraphML, nmap<br/>token handed out by GET /api/config"]
    AED["aed-gateway (opt-in) :8443<br/>in-memory agents/events; inherits full .env"]
    OTEL["otel-collector (opt-in), debug exporter"]
    PG[("Postgres: pgdata")]
    R[("Redis: no auth, 127.0.0.1:6379<br/>arq queue (pickle), rate limits, quotas, heartbeat")]
    RAW[("rawdata: gzipped feed docs, no retention")]
    RXD[("recondata: reports/*.json, monitors.json,<br/>SQLite drift DB, engine API keys (plaintext)")]
  end
  subgraph External
    FEEDS["Feeds: NVD, KEV, EPSS, OSV, ATT&CK, abuse.ch, OTX, Tor, Spamhaus"]
    PROV["Providers: AbuseIPDB, GreyNoise, VT, urlscan, RDAP, RIPEstat, crt.sh, DoH"]
    LLM["Claude API (off by default)"]
    SINKS["Slack/Teams/Telegram/email/webhooks, Splunk/Elastic/Sentinel/MISP"]
    OSINT["OSINT (Go, unguarded): crt.sh, CertSpotter, OTX, Anubis, Wayback, urlscan, GitHub, RDAP, RIPEstat, ip-api (HTTP)"]
    TGT["Scan targets (active: tls, httprobe, crawler, portscan, nmap)"]
    HOOK["Monitor webhooks (Go, no SSRF guard)"]
  end
  B -->|session + 2FA| API
  T --> API
  API --> PG
  API --> R
  R -->|pickle job payloads| W
  W --> PG
  W --> RAW
  W -->|SafeHttp, SSRF-guarded| FEEDS
  W -->|SafeHttp| SINKS
  API -->|SafeHttp, TLP-filtered| PROV
  API -->|TLP <= ai_max_tlp| LLM
  API -->|"GET /api/config -> token; POST /api/newscan; SSE"| RX
  W -->|"GET /api/scans, import reports -> assets"| RX
  RX --> RXD
  RX --> OSINT
  RX -->|admin + authorized boolean| TGT
  RX --> HOOK
  CLI -->|POST /api/v1/enrich| API
  LAB -->|mTLS via external terminator| AED
  API -->|admin proxy| AED
  MIG --> PG
  API -.->|OTLP if enabled| OTEL
  W -.->|OTLP if enabled| OTEL
```

### 3.3 Contradictions between docs and code (selected)

| # | Doc claim | Code reality | Status |
|---|---|---|---|
| 1 | `README.md:154-155` "Every outbound request goes through one client that refuses private addresses" | True for Python only. Go webhooks use a plain `http.Client` (`internal/monitor/notify.go:16-23,125-135`). Go active modules dial unguarded (`active_pipeline.go:25-100`) | Contradicted |
| 2 | ADR 0014 `:21-22`: the active-scan confirmation is "also enforced by the engine" | The engine checks a caller-supplied boolean (`serve.go:220`), and the token is free (`serve.go:129-131`) | Misleading |
| 3 | `docs/AED.md:3-5` "runs **separately** from the rest of Argus" | Same compose network; inherits `env_file: .env` via the `*app` anchor (`docker-compose.yml:7-18,128-130`) | Contradicted |
| 4 | `aed/events.py:4-5`: the Postgres store is "provided by the Alembic migration" | `aed/schema.sql:3-6` "kept OUT of the Alembic chain"; `aed/serve.py:59-61` wires `InMemoryStore()` | Contradicted |
| 5 | `THREAT_MODEL.md:14-23` (v0.1, 2026-10-08) | Omits the ReconX engine, AED and OTel. `:112` still says "Phase 0 has no authentication" | Stale |
| 6 | `THREAT_MODEL.md:22` places AI under the worker | AI is called from the API (`api/produce.py:24`) | Contradicted |
| 7 | `docs/AED.md:28` `TL_AED_ADMIN_URL=http://127.0.0.1:8443` | Inside the `api` container this is the API itself; it should be `http://aed-gateway:8443` | Wrong for Docker |
| 8 | Master tracker `:23` "OpenTelemetry (absent)"; `threatlens/README.md:9` "Phases 0-4 complete"; `app.py:147,177` `/ui` | All stale | Stale |
| 9 | `configs/config.yaml.example` lists virustotal/shodan providers | `config.Load` has **no callers** on this branch (grep), so the file is inert | Inactive |
| 10 | Untracked `threatlens/DNS/…Research.md` proposes dnspython/Celery/"React (proposed)" | React and arq already exist. DNS logic already exists in Go (`internal/dns`) and Python (`enrich/dns.py`) | Diverges; untracked |

### 3.4 Technology inventory

| Technology | Status | Evidence |
|---|---|---|
| FastAPI 0.143 / Starlette 1.7 / uvicorn 0.54 | Actively used | `api/app.py`; `Dockerfile:44` |
| arq 0.28.0 (default pickle serializer) | Actively used | `worker.py:240-271`; `.venv/.../arq/connections.py:94-95` |
| Redis 7 | Actively used: queue, rate limits, quota, heartbeat | compose `:50-62` |
| PostgreSQL 16 + SQLAlchemy 2.1 + asyncpg + Alembic | Actively used | compose; `db.py`; `migrations/` (15 revisions) |
| SQLite, Python (aiosqlite) | Tests only | `tests/conftest.py:30` |
| SQLite, Go (modernc 1.58) | Actively used: ReconX drift DB | `internal/storage/sqlite.go:37` |
| Filesystem stores (raw feeds, ReconX reports, keys, AED CA) | Actively used | `rawstore.py`; `recondata`; `aedca` |
| AED Postgres schema (`aed/schema.sql`) | Configured, not used | `aed/serve.py:59-61` |
| OpenTelemetry (API + SDK extra, collector) | Configured, off by default | `obs.py`; compose `:161-169` |
| nmap (apt, unpinned) | Actively used (ReconX image) | `reconx.Dockerfile:20` |
| chromedp / apicapture | CLI-only; disabled in the engine | `recon_api.py:129` `"browser": False` |
| fpdf2 (PDF), Jinja2 (product HTML) | Actively used | `pdf.py:22`; `products/render.py:13` |
| WeasyPrint | Not used | No import |
| Anthropic SDK (Claude) | Configured, off by default (`TL_AI_ENABLED`) | `ai.py:159-165` |
| pySigma, suricataparser, yara-python, dnstwist, qrcode | Actively used | `detect/rules.py`; `lookalike.py`; `totp.py` |
| React 18.3 / Vite 5.4 / TS 5.6 / Tailwind / Recharts | Actively used (built into the API image) | `web/package.json`; `Dockerfile:17-22` |
| Trivy, Syft SBOM, Suricata, bandit, pip-audit, semgrep, gitleaks | CI, **API image only** | `.github/workflows/threatlens.yml` |
| Google DoH resolver | Branch only (PR #1 unmerged) | `feat/google-dns-doh:internal/dns/google.go` |
| ip-api.com over plain HTTP | Actively used (Go enrichment) | `internal/enrich/asn.go:72` |
| Go `internal/config` / `config.yaml` | Legacy, inert | no `config.Load(` callers |

---

## 4. Feature status matrix

Legend:
- **Implemented-verified:** automated tests were executed and passed in this audit.
- **Implemented-undertested:** the code exists, but tests are thin or absent for the critical path.
- **Partial**, **Inactive**, **Broken**, **Planned**, **Deprecated**, **Unknown**: as named.

| Module / feature | Status | Source paths | Evidence / notes |
|---|---|---|---|
| Passive recon scan (CT, OSINT, RDAP, InternetDB) | Implemented-verified | `internal/providers/*`, `internal/cli/pipeline_run.go` | Go provider tests pass (executed). Unbounded bodies (F-24) |
| Active recon (tls, httprobe, crawler, portscan) | Implemented-undertested | `internal/cli/active_pipeline.go`, `internal/modules/*` | Unit tests pass. No private-IP guard (F-02) |
| nmap integration | Implemented-undertested | `internal/modules/nmap/nmap.go` | Arg passthrough (F-07). `-A` as non-root unverified (F-69) |
| Active-scan authorization | Partial | `recon_api.py:123-140`, `serve.go:220`, `authorize.go` | Role plus a boolean only. `--scope` is CLI-only. No persisted authorization record (tracker WS4-02) |
| Monitors / drift / change detection | Implemented-verified (logic); Partial (robustness) | `internal/monitor`, `internal/history` | Tests pass. No panic recovery (F-27). SQLite errors swallowed (F-28) |
| DNS resolver (UDP, main) | Implemented-undertested | `internal/dns/resolver.go` | **No test files** (executed: `[no test files]`). Errors swallowed (F-21) |
| Google DoH resolver | Partial (branch only) | `feat/google-dns-doh:internal/dns/google.go` | 7 tests on the branch (not executed here). Not used by `intel.Collect` (F-23) |
| Resolver abstraction | Partial (branch only) | `feat/google-dns-doh:internal/dns/resolver.go:35-50` | |
| Wildcard DNS detection | Planned | Absent; only in the untracked research doc | |
| Multi-resolver comparison | Planned | `resolver.go:127-153` is fallback, not comparison | |
| DNSSEC | Implemented-undertested | `internal/intel/dnspolicy.go:18-77` | Trusts the AD bit. Failure shows as "Not enabled" (F-70). No test |
| SPF / DMARC / DKIM / TLS-RPT / CAA | Implemented-verified (parsers) | `internal/intel/email.go`, `dnspolicy.go` | `intel_test.go` passes. Correctness gaps (F-71) |
| MTA-STS | Partial | `email.go:355-369` | TXT record only; the policy file is not fetched |
| Subdomain takeover candidates | Partial | `internal/intel/network.go:89-101`, `providers.go` | NXDOMAIN-only (F-20) |
| ReconX → assets import | Implemented-verified | `recon.py`, `assets.py` | `test_recon.py`, `test_assets.py` pass. N+1 and race (F-35) |
| Feed collection (12 connectors + custom) | Implemented-undertested | `collect.py`, `connectors/*` | `test_collect.py`, `test_connectors.py` pass except one date bomb. F-04, F-05, F-26 |
| IOC normalization / defang / extract | Implemented-verified (gaps) | `ioc/*` | `test_ioc.py` passes. IPv4-mapped and IDNA2003 gaps (F-12) |
| Enrichment / Verify / Bulk | Implemented-verified | `enrich/*`, `verify.py` | `test_enrich.py`, `test_verify.py` pass |
| Scoring / decay / P1–P4 | Implemented-undertested | `scoring/*` | 2 tests **fail** by date (executed; F-15). Stale benign evidence (F-34) |
| Knowledge base (ATT&CK, NVD, EPSS, KEV, OSV) | Implemented-verified | `kb/*` | `test_kb.py` passes. EPSS gzip bomb (F-16) |
| Cases + Markdown/PDF | Implemented-verified | `cases.py`, `pdf.py`, `api/cases.py` | `test_cases.py` passes |
| Blocklist / EDL / two-admin approval | Implemented-verified (gaps) | `blocking.py`, `api/blocks.py` | `test_blocking.py` passes. A false-positive verdict doesn't lift blocks (F-33). Mapped-IPv6 guard bypass (F-12) |
| STIX / TAXII 2.1 / exports | Implemented-verified | `share/{stix,taxii,export,select}.py` | `test_share.py` passes |
| SIEM integrations (Splunk, Elastic, Sentinel, MISP) | Implemented-undertested | `share/sinks.py`, `share/integrations.py` | Local sink only (tracker WS9-06). Cursor skips failures (F-29) |
| Alert rules → Slack/Teams/Telegram/email/webhook | Implemented-undertested | `share/alerts.py` | At-most-once delivery (F-30) |
| Detection engineering (Sigma, Suricata, YARA, Wazuh) | Implemented-verified | `detect/*` | `test_detect.py` passes. `suricata -T` in CI |
| Retro hunts | Implemented-undertested | `detect/retro.py` | Cursor tie loss (F-32) |
| Lookalike domains | Implemented-undertested | `lookalike.py` | |
| Products (daily, weekly, exec) + PDF | Implemented-verified | `products/*` | `test_produce.py` passes |
| AI report assistant | Inactive (off by default) | `ai.py` | Tests use mocks. Real-model accuracy unmeasured (tracker WS8-07) |
| Auth, sessions, RBAC, TLP, API keys, feed tokens | Implemented-verified (gaps) | `auth.py`, `session.py`, `users.py`, `tlp.py` | `test_team_security.py`, `test_session.py`, `test_tlp.py` pass. F-09 to F-11, F-48 to F-55 |
| TOTP 2FA | Implemented-verified (gaps) | `totp.py`, `argus_api.py:836-880` | F-09, F-10, F-54 |
| SSO | Partial (mock only) | `argus_api.py:996-1040`, `Login.tsx:51-66` | F-52 |
| Argus web UI | Implemented-undertested | `web/src/**` | `tsc --noEmit` passes (executed). **0 frontend tests** |
| AED gateway / agent / onboarding | Partial (lab) | `threatlens/src/threatlens/aed/*`, `internal/aed/agent`, `cmd/aed-agent` | Python AED tests and Go agent tests pass. In-memory stores (F-37). On-VM demo untested |
| Observability (OTel) | Implemented-undertested | `obs.py`, compose profile | `test_obs.py` passes. Docker/collector run pending (tracker) |
| Worker heartbeat / health | Implemented-verified | `worker.py`, `health.py` | `test_worker.py` passes |
| Backup / restore | Planned | — | Tracker WS11-11 |
| DAST (ZAP) | Planned | — | Tracker WS11-12 |
| SBOM / signed release | Partial | `threatlens.yml:112-117` | API image only. ReconX image never scanned (F-39) |
| Retention / purge | Planned (absent) | — | F-17 |
| Go `internal/config` / `config.yaml` | Inactive | `internal/config/config.go` | No callers |
| `reconx serve` standalone dashboard | Deprecated | `serve.go:118-126` | ADR 0016. Serves plain text |

---

## 5. Findings

**Format:** ID | Severity | Confidence | Component | `file:line` | Failure path | Impact | Safe way to verify | Fix | Effort. Each finding also gives the symbol and a snippet of at most 10 lines.

**Confidence:**
- **Confirmed:** the full code path was traced.
- **Likely / Needs-test:** plausible but unproven. Do not read these as confirmed.

**Markers:**
- **(LV):** lead-verified.
- **[...]:** the source sub-audit IDs.

**Counts:** 0 Critical · 5 High · 37 Medium · the rest Low/Info.

### 5.1 Test and check execution record

| Check | Status | Detail |
|---|---|---|
| `git status`, `git branch`, `git log`, `git diff` (read-only) | **Executed** | §0.1 |
| `go vet ./...` (`GOPROXY=off GOFLAGS=-mod=readonly`) | **Executed: passed** | Exit 0, no output |
| `go test ./... -count=1` (offline; module cache present) | **Executed: passed** | 33 packages `ok`. No tests in `cmd/*`, `internal/{config,dns,ui,whois}`, `pkg/models` |
| Web `tsc -p tsconfig.json --noEmit` | **Executed: passed** | Exit 0; `git status` unchanged |
| Python `pytest -q -p no:cacheprovider --ignore=tests/integration` (existing `.venv`, `PYTHONDONTWRITEBYTECODE=1`) | **Executed: failed (2)** | **803 passed, 2 failed**, 539.65 s. Failures: `tests/test_collect.py::test_allowlist_changes_are_reapplied` and `tests/test_feedback.py::test_daily_scoring_job` (`assert out["expired"] == 0` got `1`). Both are explained by F-15. HTTP is served by `httpx.MockTransport` (`tests/conftest.py:51`), so there were no live calls |
| Python integration tests (`tests/integration`, 8 tests) | **Skipped** | Needs a Postgres + Redis stack. Command: `TL_INTEGRATION=1 uv run pytest tests/integration` against a throwaway stack |
| ruff / mypy | **Skipped** | Not requested as offline checks. Command: `cd threatlens && uv run ruff check src tests && uv run mypy` |
| `npm audit`, `pip-audit`, `govulncheck` | **Skipped** | Need network. Commands: `npm audit --omit=dev`; `uv run pip-audit`; `govulncheck ./...` |
| Frontend unit / e2e tests | **Skipped: none exist** | |
| DoH branch tests | **Skipped** | Would need a branch switch or worktree. Command: `git worktree add ../argus-doh feat/google-dns-doh && cd ../argus-doh && go test ./internal/dns/...` |
| Docker/compose runs, DAST, scans | **Skipped** | Out of scope (no runtime, no network) |

### 5.2 High

#### F-01 | High | Confirmed (code) / Likely (exploitation) | ReconX engine API auth (LV) [GO-1, ARCH-3]

- **Location:** `internal/cli/serve.go:129-132, 191, 220-223, 401-403`
- **Symbols:** `handleConfig`, `handleNewScan`, `checkToken`

```go
func (s *webServer) handleConfig(w http.ResponseWriter, r *http.Request) {
	tl := threatlens.Config{}.FromEnv()
	writeJSON(w, map[string]any{"token": s.token, "threatlens": tl.Configured(), "threatlens_url": tl.URL})
}
...
	if opts.wantsActive() && !opts.Authorized {
```

**Failure path:**
1. A peer that can reach `:8787` calls `GET /api/config` with no credentials and receives the token.
2. It sends `POST /api/newscan` with `X-ReconX-Token` and `{"mode":"active","authorized":true,"nmap":true,...}`. A scan starts with no role check, no audit and no scope.
3. The same token also authorizes `POST /api/keys` (overwrite provider keys) and `/api/monitors` (webhooks).
4. GET routes (`/api/scans`, `/api/scan/{file}`, `/api/alerts`, `/api/keys` hints) need no token at all.
5. There is no `Host` or `Origin` check (grep in `serve.go`).
6. The container binds `0.0.0.0` (`deploy/reconx.Dockerfile:35`), and the compose network is flat (F-03).

**Who can reach `:8787`:**
- **(a)** Any container on the compose network, including the opt-in AED gateway, which faces the lab network.
- **(b)** Python feeds and integrations with `allow_internal` (admin-configured). They can reach `172.16/12`, which includes `reconx:8787` (`connectors/custom.py:406`).
- **(c)** When ReconX runs standalone via `reconx serve` (binds 127.0.0.1), a DNS-rebinding web page could read the token and POST, because there is no Host check. Likely; Needs-test.

**Impact:**
- Bypasses Argus RBAC and audit for active scanning of arbitrary third parties.
- Read access to all scan reports.
- Provider keys can be overwritten.
- With F-07 (nmap args) and F-02 (no IP guard): file reads via `-iL` and internal network scanning.

**Safe way to verify:** an `httptest` unit test against `(*webServer).routes()`. GET `/api/config`, then POST `/api/newscan` with the returned token, and assert 200. No network needed.

**Fix:**
- Use an env shared secret (e.g. `RECONX_ENGINE_TOKEN`, also given to the Python `Engine`).
- Require it on **every** `/api/*` route with `subtle.ConstantTimeCompare`, and stop returning it from `/api/config`.
- Allowlist the `Host` header (`reconx`, `127.0.0.1`, `localhost`).
- Put reconx on a backend network (F-03).
- Change the healthcheck from `/api/config` to a new unauthenticated `/healthz`.

**Effort:** S–M

#### F-02 | High | Confirmed (no guard exists) / Likely (exploitation) | Go active recon and webhooks: SSRF, internal reach, scope (LV) [GO-3, GO-4, GO-11, SEC-PY-3, SEC-PY-4, ARCH-11]

- **Locations:** `internal/cli/active_pipeline.go:25-100`, `internal/modules/crawler/crawler.go:63-71`, `internal/modules/httprobe/prober.go:30-39`, `internal/modules/jsanalysis/scanner.go:34-49`, `internal/monitor/notify.go:16-25,125-143`, `recon_api.py:112-129`
- **Symbols:** `runActiveReconGather`, `Crawl` (`CheckRedirect`), `AnalyzeScripts`, `Notifier.post`, `start_scan`

```go
CheckRedirect: func(req *http.Request, via []*http.Request) error {
	if len(via) >= 5 { return fmt.Errorf("too many redirects") }
	return nil
},
```

Grep shows `IsPrivate`/`IsLoopback`/`IsLinkLocal` appear only in `internal/enrich/*` and `internal/intel/*`, for display and filtering. Nothing in `internal/modules/*` or `notify.go` uses them.

**Failure path:**
1. An admin ticks "authorized" for a domain whose A record is `169.254.169.254`, an RFC1918 address or a compose service IP. `domainRegex` accepts names like `x.nip.io` (`internal/target/parser.go:15`).
2. Alternatively, a legitimately scoped target returns a 302 to `http://169.254.169.254/...`, or lists a `<script src>` on an internal host.
3. tls, httprobe, portscan, crawler, nmap and jsanalysis each resolve and dial with no address filter. The crawler follows redirects to any host; `SameOrigin` applies only to enqueued links.
4. Fetched content lands in the report, which any signed-in viewer can read (F-55).
5. **Monitor webhooks:** Argus validates only `^(https://\S+)?$` (`recon_api.py:280`). The Go client follows redirects, honours proxy env, and echoes up to 300 bytes of a non-2xx body on "test" (`notify.go:129-143`).
6. **Scope:** `--scope`/`ensureAuthorized` is enforced only in CLI commands (`nmap.go:60`, `probe.go:51`…), never on the server path (`serve.go`, `pipeline_run.go`). Python does not compare the target with the org profile. The audit row omits `authorized` (`recon_api.py:136-139`).

**Impact:** semi-blind SSRF into the compose network, or into cloud metadata on cloud hosts. Internal port scanning. Data from internal services stored in reports. Contradicts `README.md:154-155`.

**Safe way to verify:** a Go unit test using `httptest.NewServer` on 127.0.0.1 as the target, plus a second loopback server as a redirect target. Assert that `Probe` and `Crawl` reach it. No external network needed.

**Fix:**
- One shared Go dialer:
  - Resolve once.
  - Reject loopback, private, link-local, ULA and CGNAT addresses.
  - Dial the vetted IP via `net.Dialer.Control`/`DialContext`.
  - Re-check on every redirect.
- Use that dialer in all active modules and in `notify.go`.
- For webhooks, disable redirects and don't echo response bodies.
- Add an engine-side scope allowlist (from env or an Argus-managed table) enforced in `RunScanPipeline`.
- Record `authorized`, actor and time in the audit row.
- Make non-public targets opt-in.

**Effort:** M

#### F-03 | High | Confirmed (config) | Compose topology / AED gateway secrets (LV) [ARCH-1]

- **Location:** `threatlens/docker-compose.yml:7-18, 128-146`. There is no `networks:` key anywhere.
- **Symbols:** `x-app` anchor, `aed-gateway` service

```yaml
x-app: &app
  ...
  env_file: .env
...
  aed-gateway:
    <<: *app
    profiles: ["aed"]
      AED_SECRET_KEY: ${TL_SECRET_KEY:?set TL_SECRET_KEY in .env}
    ports: ["${AED_BIND_HOST_PUBLISH:-127.0.0.1}:8443:8443"]
```

**Failure path:**
1. The gateway is the only service that `docs/AED.md` tells operators to publish on a non-loopback (lab) interface.
2. Via the anchor it receives the full `.env`: `POSTGRES_PASSWORD`, `TL_SECRET_KEY` (which signs sessions and derives the vault key), provider keys and the Claude key.
3. It shares the default network with unauthenticated Redis (F-06) and the ReconX engine (F-01).
4. Any RCE or env disclosure in the gateway, which parses agent-supplied data, yields every secret and allows session forgery and pivoting.

**Impact:** full platform compromise from the lab-facing service. Contradicts `docs/AED.md:3-5` ("runs separately"). Applies only when `--profile aed` is enabled.

**Safe way to verify:** `docker compose --profile aed config` (offline render), then inspect the aed-gateway `environment`/`env_file`. On a throwaway stack, `docker network inspect threatlens_default`.

**Fix:**
- Drop `<<: *app` for the gateway, or override `env_file: []`. Pass only `AED_*` and a **separate** `AED_SECRET_KEY`.
- Define a `backend` network (`internal: true`) for db, redis, reconx, api and worker.
- Define an `aed` network shared only by the gateway and the api proxy.
- Remove the dead `./src:/app/src:ro` mount (`:146`).

**Effort:** S

#### F-04 | High | Confirmed (code path) / Likely (exact cadence) | Collector failure handling (retry storm) (LV) [TI-1]

- **Locations:** `threatlens/src/threatlens/collect.py:328-332`, `collect.py:202-212`, `worker.py:99-106`
- **Symbols:** `Collector.run`, `Collector.due`, `enqueue_due`

```python
        except (FetchError, BlockedAddressError, httpx.HTTPError, SchemaDriftError, OSError, ValueError) as e:
            summary.status = "failed"
            summary.error = f"{type(e).__name__}: {e}"[:1000]
            drift = isinstance(e, SchemaDriftError)
            await self._fail(src.id, summary, now, info.interval, info.min_interval, drift, raw_id)
```

**Failure path:**
1. Any exception outside the caught tuple escapes `run` without calling `_fail`. Examples:
   - `TypeError`: e.g. feed JSON `[null]` reaching `require()`, where `k not in None` raises (`connectors/base.py:134-137`).
   - `KeyError`, `AttributeError`, `OverflowError`.
   - `SQLAlchemyError` (e.g. a deadlock).
   - `RawStoreError`.
   - `asyncio.CancelledError` at the 15-minute job timeout.
2. `next_run_at` and `last_run_at` stay unchanged, and no `ConnectorRun` row is written.
3. `due()` selects sources with `next_run_at <= now` (`collect.py:210`), and `enqueue_due` runs every minute.
4. The `too_soon` guard relies on `last_run_at`, which was never updated (`collect.py:247-252`).

**Impact:** the source is re-fetched about every minute, ignoring `min_interval` (e.g. Spamhaus 24 h, URLhaus 5 min). This risks provider bans, and the failure is invisible in source health and run history. The same pattern exists in `_run_kb` (`collect.py:683`).

**Safe way to verify:** a unit test with a mocked `SafeHttp` returning `b"[null]"` for Feodo. Assert that `run()` raises `TypeError` and that `Source.next_run_at` is unchanged.

**Fix:**
- Add a final `except Exception` that calls `_fail`. For `CancelledError`, call `_fail` and then re-raise.
- Make `_fail` always advance `next_run_at` and `last_run_at`.

**Effort:** S

#### F-05 | High | Confirmed (code path) / Needs-test (outcome timing) | Stale intel: unchanged feeds expire live IOCs (LV) [TI-2]

- **Locations:** `collect.py:268-273, 280-300`; `collect.py:496` (the only `last_seen` refresh); `scoring/store.py:419`
- **Symbols:** `Collector.run` (`not_modified` / `unchanged` branches), `sighting_signal`

```python
            if result.not_modified:
                summary.status = "not_modified"
                await self._finish(src.id, summary, now, info.interval, health="ok", checkpoint=new_checkpoint)
                return summary
...
                if doc is not None and doc.parse_status == "parsed" and not force:
                    summary.status = "unchanged"
```

**Failure path:**
1. A feed still lists an IOC but answers 304, or returns a body with an identical hash.
2. Both branches return before `_ingest`, so `Sighting.last_seen` (set only at `collect.py:496`) is never bumped.
3. Scoring decays from `sg.last_seen` (`scoring/store.py:419`) with per-type half-lives (IP: 10 days, `config/scoring.yaml`).
4. `daily_scoring` marks the indicator `expired`.
5. It drops out of exports, TAXII, alerts and SIEM pushes, because `share/select.py:62` requires `active`.

**Impact:** silent loss of indicators that the source still reports. Static custom lists and ETag-served feeds are hit hardest.

**Safe way to verify:** a test in `test_collect.py` style. Collect a fixture, advance the `Clock` 30 days, collect the same fixture again (status `unchanged`), run `rescore(now=clock())`, and assert the indicator is still `active`. It is expected to fail today.

**Fix:** on `unchanged`/`not_modified`, do one of:
- Run a single `UPDATE sightings SET last_seen=:now WHERE source_id=:sid AND indicator_id IN (<ids from the last parsed doc>)`.
- Keep a per-source "still listed as of" timestamp.

**Effort:** M

### 5.3 Medium

All rows use the format above. `F-xx (src)` gives the cross-reference to the sub-audit ID.

| ID | Sev | Conf | Component | `file:line` · symbol · snippet | Failure path | Impact | Safe verify | Fix | Eff |
|---|---|---|---|---|---|---|---|---|---|
| F-06 (SEC-PY-2, ARCH-2) (LV) | Medium | Confirmed (code) / Likely (exploit; needs Redis-write foothold) | Redis / arq | `worker.py:241` `WorkerSettings` · `redis_settings = RedisSettings.from_dsn(...)` with no `job_serializer`. arq 0.28.0 `connections.py:94`: "defaults to pickle.dumps". Compose `:50-56`: no `requirepass`, publishes `127.0.0.1:6379` | Any host-local process (via the published port) or any compose container (F-01/F-03) writes a crafted job, and the worker unpickles it | Code execution in the worker, which holds the DB DSN and all keys | arq source read (done). On a throwaway stack, `redis-cli -p 6379 ping` from the host | Redis `requirepass`/ACL in `TL_REDIS_URL`. Publish 6379 only via a dev override. JSON `job_serializer`/`job_deserializer` in both `WorkerSettings` and `create_pool` | S |
| F-07 (GO-2) (LV) | Medium | Confirmed | nmap arg passthrough | `internal/modules/nmap/nmap.go:320-332` `ValidateArgs` only blocks exact `-oX/-oN/-oG/-oA/-oS`, `--stylesheet*`, `--resume` and `--iflist`. `pipeline_run.go:32` `NmapArgs string json:"nmap_args"`. `nmap.go:99-100` `full = append(full, host)` | Via F-01, POST `nmap_args:"-iL /etc/hosts 10.0.0.0/8 --script vuln"`, or `-oNfile` (the attached form isn't blocked) | File read, file write, arbitrary ranges. The Python API strips the field (`recon_api.py:112-121`; `test_recon.py`) | Unit test: `ValidateArgs([]string{"-oNx"})` should return an error | Remove `nmap_args` from the HTTP path (profiles only). CLI flag allowlist; reject non-flag tokens; put `--` before the host; validate `nmap_ports` in Go | S |
| F-08 (SEC-PY-1, TI-21) (LV) | Medium | Confirmed | SafeHttp redirect credential forwarding | `net/http.py:261-273` `_follow` · `url = urljoin(str(resp.url), resp.headers["location"])` … `build_request(method, url, params=params, headers=headers, ...)` | The upstream (or an open redirect on it) returns 302/307 to another public host. The same headers (`X-OTX-API-KEY`, `Auth-Key`, `Authorization`, custom `auth_header`) are re-sent; 307/308 also resend the POST body | Provider, SIEM or feed credentials leak to a third party | `httpx.MockTransport` test: 302 to `https://other.example/`, assert the second request has no `X-Api-Key: sk-****` | On origin change, drop all headers except UA/Accept. Refuse cross-origin 307/308 POSTs | S |
| F-09 (SEC-PY-5) (LV) | Medium | Confirmed | 2FA enrolment overwrite | `argus_api.py:855-866` `two_factor_enable` · `if not totp.verify_totp(body.secret, body.code): ...` then `await users.set_totp_secret(s, who.name, body.secret, ...)` | A stolen 12 h session posts an attacker-chosen secret plus a valid code. There is no check for an existing secret and no password or current-code requirement | Durable account takeover; the owner is locked out of 2FA | TestClient: TOTP-enabled user, POST enable with a new secret. It currently returns 200 | When `totp_secret` exists, require the current code. Require password re-entry. Generate the secret server-side and keep it in the session | S |
| F-10 (SEC-PY-6) | Medium | Confirmed | Secrets at rest | `users.py:205-212` `set_totp_secret` · `row.totp_secret = secret`. `argus_api.py:960-977` `sso_save` stores `client_secret` in `app_settings` JSON | Any DB read (backup, a SQLi elsewhere, a volume copy) exposes TOTP seeds and IdP client secrets. `vault.seal` exists but is unused here | 2FA bypass; IdP secret reuse | `SELECT totp_secret FROM users` on a dev DB | `vault.seal/unseal` plus a migration; MultiFernet for rotation | S–M |
| F-11 (SEC-PY-7) | Medium | Needs-test | AED cert-header trust | `aed/config.py:31` `trust_cert_header`. `aed/gateway.py:174-175` · `app.dependency_overrides[require_agent] = _cert_agent`. Compose `:140-142` | Agents need the flag on. The gateway port is published directly and no reference mTLS proxy ships. Anyone with a copy of an issued (public) agent cert can send it in `X-AED-Client-Cert` and impersonate that agent | Telemetry poisoning, forged heartbeats (lab) | Unit test: flag on, POST `/aed/heartbeat` with a previously issued cert PEM over plain HTTP. Expect 200 | Ship a reference proxy. Bind the gateway to the proxy network only. Add a proxy→gateway shared secret, or terminate mTLS in uvicorn | M |
| F-12 (TI-5, TI-6) | Medium | Confirmed | IOC normalization and never-block guard | `ioc/normalize.py:74-82` `_ip` · `ip = ipaddress.ip_address(raw.strip().strip("[]"))` … `return Observable(t, ip.compressed)`. `:98-105` `d.encode("idna")`. `blocking.py:208-213` `Guard._ip` · `if not ip.is_global: ...` | (a) `::ffff:1.2.3.4` and `1.2.3.4` get different keys, so allowlist matching splits. (b) A `%eth0` scope id is accepted, allowing unlimited duplicates. (c) IDNA2003 maps `straße.de` to `strasse.de`, a different domain. (d) `::ffff:8.8.8.8` passes `Guard._ip` (`is_global` is True and it isn't in `PUBLIC_RESOLVERS`), so it gets exported in `ip.txt` | Allowlist and never-block bypass via an odd spelling (enforcing still needs two admins); duplicates | `normalize(IPV6,"::ffff:1.2.3.4")` vs `normalize(IPV4,"1.2.3.4")`. `Guard(...).why(parse_target("::ffff:8.8.8.8"))` returns `None` | Fold mapped, NAT64, 6to4 and Teredo addresses to IPv4. Reject `%`. Use the `idna` package (IDNA2008). Apply the guard to the embedded v4 | S–M |
| F-13 (GO-5) | Medium | Confirmed | Engine HTTP server resources | `serve.go:69` · `httpSrv := &http.Server{Handler: srv.routes()}`. `:196` `json.NewDecoder(r.Body).Decode(&opts)`. jobManager has no cap or eviction | No server timeouts (slowloris), unbounded body, unbounded concurrent scans. The jobs map grows forever and each entry holds a full report. No graceful shutdown | Engine memory exhaustion or crash; uncontrolled parallel third-party traffic | Loop of POSTs in a test, watching `runtime.MemStats` | `ReadHeaderTimeout`/`IdleTimeout`. `http.MaxBytesReader`. Semaphore of 2–4. TTL eviction. `signal.NotifyContext` + `Shutdown` | S–M |
| F-15 (TI-3) | Medium | Confirmed (executed) | Clock-dependent tests (the 2 failures) | `collect.py:756` `await rescore(sm, settings, ids=ids)`. `jobs.py:141` `res = await rescore(sm, settings)` (no `now=`). `tests/test_collect.py` `Clock` fixed at 2026-10-08 | The fixture sighting dates from 2026-10-08. With an IP half-life of 10 days, priority 76.5 drops below 10 after about 29 days (around 2026-11-06). The wall-clock rescore then expires it. Executed result: `assert 1 == 0` in `test_daily_scoring_job`, and `test_allowlist_changes_are_reapplied` fails | CI permanently red; production paths aren't clock-injectable | Run both tests with time frozen at 2026-10-09 | Add `now:` parameters to `daily_scoring` and `reapply_allowlist`, passed through to `rescore`; tests pass `Clock()()` | S |
| F-16 (TI-4) | Medium | Confirmed | EPSS gzip bomb | `kb/epss.py:38-41` `parse_epss` · `raw = gzip.decompress(body) if body[:2] == b"\x1f\x8b" else body` … `if len(raw) > _MAX_UNZIPPED:` | A gzip of 32 MiB or less (served without Content-Encoding, so the decoded-size cap doesn't apply) is fully inflated before the size check | Worker OOM crash loop, because the archived bomb is re-read | Unit test in a throwaway process with `gzip.compress(b"0"*300MiB)` | `zlib.decompressobj(wbits=31).decompress(body, _MAX_UNZIPPED+1)`; fail on overflow | S |
| F-17 (DB-1, TI-24) (LV) | Medium | Confirmed (absence) / Needs-benchmark (timing) | Retention | `models.py:445-457` `AuditLog`, `:107-126` `RawDocument`. `rawstore.py:35-44` `put`. `worker.py:257-269` crons include no purge job. Grep for `retention\|purge\|prune` finds only the per-source delete (`catalog.py:326-327`) | Every distinct feed body is stored forever (DB row plus gzip file). `audit_log`, `connector_runs`, `integration_runs`, `alert_events` and expired `enrichments` are never deleted | Unbounded disk and DB growth. A full disk raises `OSError`, which feeds F-04 | Measure `rawdata` and `pg_total_relation_size` on a running instance | Retention cron with configurable windows and batched deletes (file and row). Partition `audit_log` if needed | M |
| F-18 (DB-2) (LV) | Medium | Confirmed (mismatch) / Needs-benchmark | Search index mismatch | `argus_intel.py:147-148` · `or_(func.lower(ObsRow.value).like(_like(q), escape="\\"), labels.like(...))` vs `models.py:150-155`, a GIN trigram index on bare `value`. `labels` is `CAST(JSONB AS VARCHAR) LIKE` | The predicate can't use the trigram index, and the JSONB-cast LIKE is unindexed | Likely a sequential scan per global search | `EXPLAIN (ANALYZE, BUFFERS)` on staging | `ObsRow.value.ilike(...)` (as `api/v1.py:340` already does). GIN on `labels` with `@>` for tags | M |
| F-19 (DB-3, DB-4) | Medium | Confirmed (DB-3) / Likely (DB-4) | Ingest transactions | `collect.py:309-320` · `async with self.sm() as s, s.begin(): ... for i in range(0, len(merged), BATCH):`. `collect.py:455-499` `o.sightings_count = (o.sightings_count or 0) + 1`, `sg.times_reported += 1` | The whole feed runs in one transaction (long locks, all-or-nothing). Python-side read-modify-write counters lose updates under concurrent writers | Lock contention; slightly wrong counts and labels | Watch `pg_stat_activity` during a large synthetic feed; run two overlapping feeds in a test | Commit per batch (the statements are already idempotent). Use SQL-side increments | S–M |
| F-20 (GO-6) | Medium | Confirmed | Takeover candidates | `internal/intel/network.go:89-101` `resolveOne` · `case len(res.IPs) > 0: res.Status = "resolves"` … `case nx: ... res.DanglingTarget = ...` | A CNAME into S3, GitHub Pages or Heroku that still resolves is never flagged. Only NXDOMAIN chains are | Common takeover cases are missed (the output does say "requires verification") | Fake-resolver unit test (needs an interface seam) | Flag any CNAME to a `Dangling:true` provider as a lower-ranked candidate. Optional opt-in fingerprint check | M |
| F-21 (GO-7) | Medium | Confirmed | DNS failure reported as empty or NXDOMAIN | `internal/dns/resolver.go:72-119` `Lookup` swallows per-type errors (`if err == nil && len(records) > 0`). Branch `feat/google-dns-doh:internal/dns/resolver.go:139-156` · `if len(res.Records) > 0 { res.Status = "NOERROR" } else { res.Status = "NXDOMAIN" }` | When all resolvers time out, `Lookup` returns an empty result with a nil error. On the branch it is stamped NXDOMAIN with provenance | Fabricated answers; missing SPF/DMARC hidden | Unit test against `127.0.0.1:1`, expecting an error | Return an error when every query failed. Take Status from the real Rcode | S |
| F-22 (GO-8) | Medium | Likely | DNS truncation | `internal/dns/resolver.go:65-68` `NewResolver` · `client: &dns.Client{ Timeout: timeout }`. `:134` `ExchangeContext` with no `in.Truncated` handling | Large TXT or DNSKEY answers get truncated over UDP. There is no TCP retry, and `Lookup` sets no EDNS0 | Partial SPF/DKIM; false DNSSEC "not enabled" | Local `miekg/dns` test server returning TC=1 | Retry over TCP on `Truncated`. Set EDNS0 | S |
| F-23 (GO-9) | Medium | Confirmed | DoH choice not used end-to-end | `internal/cli/pipeline.go:63`, `pipeline_run.go:121` · `intel.Collect(ctx, rdns.NewResolver(nil, 5*time.Second), ...)` | With `dns.provider: google`, only the DNS-records tab uses DoH. SPF, DMARC, DKIM, DNSSEC, CAA, PTR and Cymru still go over plaintext UDP/53 to hard-coded resolvers | Privacy and egress expectations not met; silent empty intel where port 53 is blocked | `grep -rn "NewResolver(" internal cmd` (done; 5 sites) | Build one resolver from config and inject it into `intel.Collect` | M |
| F-24 (GO-10) | Medium | Confirmed | Unbounded Go response bodies | `internal/providers/crtsh/crtsh.go:106` · `json.NewDecoder(resp.Body).Decode(&entries)`. Same pattern in alienvault, anubis, certspotter, githubcode, urlscan, wayback, `enrich/ripestat.go`, `asn.go`, `intel/cvedb.go`, `internetdb.go`, `whois/rdap.go`, `httprobe/prober.go:88`, `jsanalysis/scanner.go:49` | A hostile source or target streams gigabytes within the timeout | Engine OOM; the in-flight scan is lost | `httptest` server streaming 1 GB, watching RSS | One `io.LimitReader` helper: 10–50 MB for providers, 2 MB for probes | S–M |
| F-25 (TI-15) | Medium | Likely | Large-feed memory and event-loop stalls | `collect.py:303` · `items = list(connector.parse(result.body))`. `rawstore.py:42` `gzip.compress(body, ...)` runs synchronously. `connectors/custom.py:324-336`: TAXII aggregates up to 50 pages × 20 MiB | Parsing and compression run synchronously in the event loop. TAXII and MISP are not covered by `MAX_ITEMS` | Memory spikes; heartbeat and timeout delays | Profile `parse_taxii` on a large synthetic envelope | Cap total bytes and items for TAXII/MISP. Move parse and compress to `asyncio.to_thread` | M |
| F-26 (TI-16) | Medium | Needs-test | One bad row fails a whole feed | `connectors/feeds.py:140-148` `UrlHaus.parse` · `rows = csv.reader(ln for ln in text.splitlines() ...)` … `raise SchemaDriftError(...)`. `connectors/custom.py:265-266` `fromtimestamp(int(ts))` | `splitlines()` also splits on U+2028, `\x85` and similar, so the column count is off and the whole document is treated as drift. A MISP timestamp like `"²"` or a huge value raises `ValueError`/`OverflowError` (the latter feeds F-04) | Data-poisoning DoS of a feed | Fixture row containing U+2028 | `csv.reader(io.StringIO(text, newline=""))`. Skip and count bad rows. Guard the timestamp conversion | S |
| F-27 (GO-12) | Medium | Confirmed (no recover) / Likely (crash) | Monitor scheduler isolation | `serve.go:65` · `go srv.monitors.Loop(context.Background(), time.Minute)`. `serve_monitor.go:73,115` `go func() { _, _ = s.monitors.RunOne(context.Background(), m.ID) }()` | A panic in third-party-data parsers under `RunOne` kills the whole engine, because nothing calls `recover`. `Store.Update` errors are discarded | Monitoring outage until restart | Inject a panicking scan in a test | `defer recover()` with logging. Queue-length check. Signal context | S |
| F-28 (GO-13, DB-11) | Medium | Confirmed | ReconX SQLite | `internal/storage/sqlite.go:37` · `conn, err := sql.Open("sqlite", dbPath)`. `pipeline_run.go:232-237` · `_, _ = db.SaveScan(...)`. No `scan_id` index; FKs not enabled | Concurrent saves get `SQLITE_BUSY`, and the error is discarded. Lookups by `scan_id` do full scans. FKs aren't enforced | Silent loss of drift history | Concurrent `SaveScan` test with `-race` | `_pragma=busy_timeout(5000)`, WAL, `foreign_keys(1)`. Index on `scan_id`. Log errors | S |
| F-29 (TI-7) | Medium | Confirmed | SIEM push cursor | `share/sinks.py:395-397` · `failed = sum(1 for it in body.get("items", []) if ... >= 300)`. `share/integrations.py:285-290` · `after = (rows[-1].ind.updated_at, rows[-1].ind.id)` | Elastic `_bulk` returns 200 with item-level 429s, and the cursor still advances past them. Sentinel behaves the same way | Permanent silent gaps downstream | Mock `_bulk` with `status:429` items | Don't advance past failures. Mark the run "partial". Keep a retry list | M |
| F-30 (TI-9) | Medium | Confirmed | Alerts at-most-once | `share/alerts.py:449-455` · `r.cursor = {"since": ...}` is committed before `deliver`. `:513-516` `"sent" if ok else f"failed: {err}"` | After a channel outage, or a crash after the commit, the event is never resent: dedup blocks it and the cursor has moved on. Rate-limited events are never retried either | Lost high-priority alerts | Make the sink raise `FetchError` and run evaluate twice. Nothing is resent | Re-pick undelivered events with capped attempts | M |
| F-31 (TI-11) | Medium | Confirmed | Allowlist refresh abort | `allowlist.py:194-200` · `with zipfile.ZipFile(io.BytesIO(r.body)) as z: info = z.infolist()[0]`. `jobs.py:100-111`: the except tuple lacks `BadZipFile`/`IndexError` | If Tranco returns HTML or an empty zip, later origins are skipped and `reapply_allowlist()` never runs | Own assets can stay active indicators for a day | Mocked 200 response with `b"<html>"` | Catch errors per origin. Run `reapply_allowlist` in `finally` | S |
| F-32 (TI-10) | Medium | Confirmed | Cursor ties drop rows | `detect/retro.py:70-79` · `Indicator.created_at > since` … `.limit(MAX_PER_PACK)`. `collect.py:435` gives a whole run the same `created_at = now`. `share/alerts.py:218-229` has the same pattern | When more than 500 rows share one timestamp, the remainder is skipped forever | Retro-hunt and alert coverage loss after bulk loads | Insert 600 rows with the same timestamp and run twice | `(timestamp, id)` tuple cursor, as `share/select.page` does | S–M |
| F-33 (TI-13) | Medium | Confirmed | False-positive verdict doesn't lift blocks | `scoring/feedback.py:51-81` `apply_feedback` (no `blocking` import). `blocking.py:566-580` `export_entries` re-checks only the allowlist guard. `models.py:806-813` `ix_blocks_key` is not unique | An analyst marks a value as a false positive, but the enforced block keeps being exported until it expires (up to 30 days). Concurrent creates can produce duplicate live blocks | Confirmed false positives stay on firewalls | Enforce a block, apply fp, render `ip.txt` | On fp, lift or demote linked blocks (audited). Partial unique index `WHERE lifted_at IS NULL` | M |
| F-34 (TI-14) | Medium | Confirmed (code) / Needs-test (effect) | Stale benign evidence | `scoring/model.py:116` · `d = 1.0 if sg.kind == "benign" else decay(age, half)`. `scoring/store.py:421-423` ignores `Enrichment.expires_at` | Old "harmless" verdicts never decay and keep suppressing the score, while malicious ones fade | False negatives | Score with a one-year-old benign row, and again without it | Ignore or decay evidence past `expires_at` | S |
| F-35 (DB-5, DB-6) | Medium | Confirmed (N+1) / Likely (race) | Asset import | `assets.py:279-282` · `await s.flush(); have = {p.cpe: p for p in (await s.scalars(select(AssetProduct).where(AssetProduct.asset_id == a.id))).all()}`. `:237-257` SELECT-then-INSERT on `sha256` and `canonical_key` | About 2N round-trips per import. Concurrent imports hit an unhandled `IntegrityError`, returning 500 | Slow imports; ungraceful duplicates | Count statements with `echo=True`; send two parallel POSTs | Preload with `IN`. Use `ON CONFLICT` via `upsert_insert` | S |
| F-36 (DB-7, DB-8) | Medium | Confirmed (pattern) / Needs-benchmark | Pagination and heavy reads | `api/v1.py:41-42` · `Offset = Annotated[int, Query(ge=0, le=1_000_000)]`, plus a full `count()` per request. `argus_views.py:108-112` loads `.limit(20_000)` ORM rows for the map | Deep OFFSET walks; a count per request; 20k ORM objects per map request | Latency and memory at scale | `EXPLAIN ANALYZE` with `offset=100000`; profile the map endpoint | Keyset pagination (already used in TAXII). Approximate totals. Aggregate the map in SQL and cache it | M |
| F-37 (ARCH-8) | Medium | Confirmed (code/doc) / Needs-test (runtime) | AED persistence | `aed/serve.py:56-62` · `store=InMemoryStore(), event_store=InMemoryEventStore(),`. `aed/events.py:4-5` vs `aed/schema.sql:3-6` | `restart: unless-stopped` wipes the registry, events and alerts, while the CA persists | Lost lab telemetry; docs and SVG are wrong | Lab: enroll, restart, observe | Wire the Postgres store via Alembic, or document it as in-memory and lab-only | M |
| F-38 (ARCH-9) (LV count) | Medium | Confirmed (counts) / Likely (impact) | Test DB dialect | `tests/conftest.py:30` · `e = make_engine(f"sqlite+aiosqlite:///{…}")`. Only `tests/integration/test_stack.py` (8 tests) targets Postgres, out of 535 test functions | JSONB, ON CONFLICT, locking and ILIKE paths for Phases 5–8 never run on Postgres | Postgres-only bugs ship | Parametrize the engine via an env var; run on the CI Postgres service | Same as verify | M |
| F-39 (ARCH-6, ARCH-7) | Medium | Confirmed | CI and supply-chain gaps | `.github/workflows/threatlens.yml:6,8` paths exclude `internal/**` and `cmd/**`. `build.yml:1-12` has no `permissions:`. `build.yml:24` `go-version: '1.25'` + `check-latest` vs `reconx.Dockerfile:7` `golang:1.25.0`. Actions use mutable tags (`actions/checkout@v7`, `trivy-action@v0.36.0`). `uvx semgrep` is unpinned | The ReconX image (nmap, curl, the Go binary) is never Trivy- or SBOM-scanned. No `go vet`, golangci-lint or govulncheck. Go changes never trigger the compose smoke test | Undetected vulnerabilities in the most exposed binary; CI tag-hijack risk | Read the workflows (done) | Add Go paths to the smoke test. Trivy + SBOM for `argus-reconx`. `go vet` + `govulncheck`. Pin actions by SHA. `permissions: contents: read`. Dependabot/Renovate | S |
| F-40 (ARCH-10) | Medium | Confirmed | Duplicated Go/Python capabilities | `internal/providers/crtsh/crtsh.go:33` `defaultBaseURL = "https://crt.sh/"` vs `enrich/crtsh.py:18`. `internal/enrich/ripestat.go:51` vs `enrich/ripestat.py:30`. `internal/monitor/notify.go` vs `share/alerts.py`. Go monitor loop (`serve.go:65`) vs arq cron | Two clients per provider (quotas don't add up: Go calls bypass `RedisQuotaStore`). Two schedulers, two alert paths, two key stores (the Go keystore is plaintext JSON; the Python vault is Fernet) | Every fix is needed twice; SSRF and TLP policy differ by path | Grep provider hosts in both trees | Assign ownership (§6): ReconX becomes scan executor plus report renderer; scheduling and alerts move to arq plus `share/alerts`; keys flow from Argus | L |
| F-41 (ARCH-4, SEC-PY-9) | Medium | Likely | Cookie `Secure` and client IP behind a proxy | `webapp.py:216` · `secure=request.url.scheme == "https",`. `Dockerfile:44`: uvicorn runs without `--proxy-headers`/`--forwarded-allow-ips` | Behind a TLS proxy in another container, uvicorn sees `http`, so the cookie is issued without `Secure`. The rate-limit key becomes the proxy IP (feeds F-48) | Cookie sent in cleartext if the HTTP port is reachable; a single shared rate-limit bucket | Run behind nginx on a test host and inspect `Set-Cookie` | `TL_COOKIE_SECURE` (true in prod). Configurable `FORWARDED_ALLOW_IPS`. HSTS. `start.sh` writes `TL_ENV=prod` | S |
| F-42 (ARCH-14) | Medium | Confirmed (doc) / Likely (effect) | AED admin proxy URL | `threatlens/docs/AED.md:28` · `TL_AED_ADMIN_URL=http://127.0.0.1:8443` | Inside the `api` container this URL points at the API itself, so "Lab endpoints" stays at 503 | Broken lab setup | Probe with `docker compose exec api` (lab) | Document `http://aed-gateway:8443` for Docker | S |
| F-43 (TI-8) | Medium | Confirmed | No downstream revocation of decayed IOCs | `share/select.py:62-63` · `live = and_(Indicator.status == "active", ...)`; `state = or_(live, Indicator.status == "false_positive") if rules.revocations else live`. `sinks.py:302-337` `ecs()` sends no `valid_until` | An indicator pushed earlier and later expired is never retracted. Only false positives are | Stale intel stays enforced in SIEM detections | Push, expire, push again | Send expired and below-threshold rows as revocations or `valid_until` updates | M |
| F-44 (TI-12) | Medium | Likely | OTX paging and checkpoint | `connectors/feeds.py:351-371` `Otx.fetch` · `while url and len(pages) < OTX_MAX_PAGES:` … `return {**checkpoint, "modified_since": newest or ...}` | Beyond 20 pages, the checkpoint jumps past unfetched pulses. The `next` URL comes from the response and is fetched with the API key | Data loss on busy pulls; key sent to a host the response chooses (see F-08) | Mock 25 pages | Advance the checkpoint only when pages are exhausted. Pin `next` to the OTX host | S–M |

### 5.4 Low / Info

| ID | Sev | Conf | Component | `file:line` · symbol · snippet | Failure path / impact | Fix | Eff |
|---|---|---|---|---|---|---|---|
| F-48 (SEC-PY-8) | Low | Confirmed | Login lockout | `webapp.py:185-188` `login` · `limiter.hit(f"login-user:{login_key(body.username)}", 10)` runs before auth | 10 requests/min for `admin` locks the real admin out with 429 (targeted DoS) | Count only failures; add back-off | S |
| F-49 (SEC-PY-10) | Low | Confirmed | `/app/api/*` auth structure | `recon_api.py:61-67` `_change` is hand-rolled; GETs use only `_me` | No per-user rate or concurrency limit: unbounded SSE, and `/status` refreshes the engine token on every call. A future POST that forgets `_change` gets no CSRF check | A `session_require(role)` dependency with CSRF and rate limit | M |
| F-50 (SEC-PY-14) | Low | Confirmed | Four-eyes identity namespace | `blocking.py:379` · `if policy["require_second_approver"] and b.requested_by == actor[:100]:`. `auth.py:69`: key names are independent of usernames | One admin can approve their own block through a same-named API key or a second account. The audit log can't tell the two kinds apart | Store `kind:id`; make names unique across both tables | M |
| F-51 (SEC-PY-15) | Low | Confirmed | Password policy | `users.py:32` · `MIN_PASSWORD, MAX_PASSWORD = 6, 256` | Weak passwords accepted | 12+ characters plus a blocklist; scrypt N=2^15 or argon2id | S |
| F-52 (SEC-PY-12, FE-3) | Low | Confirmed (conditional) | SSO mock | `argus_api.py:1002-1021` `sso_mock_login`. `settings.py:70`. `Login.tsx:60-66` calls `/app/api/auth/sso/mock` | With `TL_SSO_MOCK=true` in prod, any email gets an analyst session and bypasses TOTP. The UI SSO buttons always call the mock | Refuse the flag when `env=prod`. Hide the buttons unless SSO is configured | S |
| F-53 (SEC-PY-16) | Low | Confirmed | Session revocation | `session.py:30,50-52`. `webapp.py:222-228`: logout only deletes the cookie | A copied cookie stays valid for 12 h after logout | Server-side session id, or a `session_epoch` | M |
| F-54 (SEC-PY-17) | Low | Confirmed | TOTP brute force and audit order | `webapp.py:191-198` `login` | About 14k guesses a day per account. The `user.login` audit row is written before the second factor (roll-back behaviour Needs-test) | Strict failed-2FA counter; write the audit row after full auth | S |
| F-55 (SEC-PY-11) | Low | Confirmed | Viewer least privilege | `recon_api.py:101-109` `scans` · `await _me(request)`. `api/aed_api.py:36-51`. `argus_api.py:542-566` `neverblock` | Viewers can read all scan reports, AED telemetry and internal CIDRs/domains | Require at least analyst, or document it | S |
| F-56 (SEC-PY-13) | Low | Likely | AED agent identity | `aed/gateway.py:42-45`: `EnrollRequest.agent_id: str` is unvalidated. `api/aed_api.py:26` has the `_AGENT_ID` regex | The agent chooses its own id, which can collide or be impossible to revoke via Argus | Validate it, bind it to the enrollment, or generate it server-side | S |
| F-57 (SEC-PY-18) | Info | Confirmed | `trust_env` on internal clients | `recon.py:58-63`, `aed_admin.py:49` `httpx.AsyncClient(...)` | `HTTP(S)_PROXY` would route the engine token and AED bearer through a proxy | `trust_env=False` | S |
| F-58 (SEC-PY-19) | Info | Needs-test | SSRF guard: deprecated `::/96` | `net/guard.py:36-45` `_embedded_v4` | The IPv4-compatible form `::7f00:1` isn't unwrapped (Linux doesn't route it) | Add `::/96` to `_EXTRA_BLOCKED` | S |
| F-59 (SEC-PY-20) | Info | Confirmed | Hardening | `aed/install.py:27` `curl_flags = '-fsSL -k --proto "=https"'`. No HSTS (`api/app.py:55-63`). `TL_SECRET_KEY` has no prod fail-fast and no minimum length; if unset, each worker gets its own ephemeral key | Defence-in-depth gaps; sessions break across the 2 workers when the secret is unset | Pin with `--cacert`. HSTS. Require a secret of at least 32 bytes in prod. Per-purpose HKDF subkeys | S–M |
| F-60 (ARCH-5, corrected by lead) | Low | Confirmed | Release hygiene | `git log main..chore/phase9-hardening` lists 7 commits (`08417d6`, `6d1caad`, …). `main` is 1 commit ahead of `origin/main` | The README installs from `main`, which lacks the heartbeat fix, the DNS64 availability fix, the launcher and observability. **Not a security regression**: `main`'s guard is stricter | Open a PR from `feat/ws11-10-observability` to `main` after the P0 fixes | S |
| F-61 (GO-16) | Low | Confirmed | Report name guard | `serve.go:823-826` `isSafeReportName` · `!strings.ContainsAny(name, "/\\") && !strings.Contains(name, "..")` | Solid. On Windows hosts, alternate data stream names (`a:x.json`) are theoretically possible | Require the `recon_` prefix and `filepath.Base(name)==name` | S |
| F-62 (GO-17) | Low | Confirmed | CLI nmap target parsed as an option | `internal/target/parser.go:107-112` org fallback. `nmap.go:99-100` | `reconx nmap -- --script=x` is passed through as an option (operator-controlled) | Reject a leading `-`. Insert `--` before the host | S |
| F-63 (GO-18) | Low | Confirmed | Go keystore | `internal/keystore/keystore.go:142-155` `save` writes plaintext JSON, 0600. `serve.go:349` calls `keystore.Open("")` per request | Plaintext keys; lost-update race; Windows ACLs | Package-level lock; document it; or source keys from Argus (F-40) | S |
| F-64 (GO-19) | Low | Confirmed | AED pin hostname | `internal/aed/agent/pin.go:42,60` · `cs.PeerCertificates[0].Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter})` | No `DNSName`, so any ServerAuth leaf from the pinned CA is accepted. Minimum is TLS 1.2 | Set `DNSName` from `cs.ServerName`; require TLS 1.3 | S |
| F-65 (GO-20) | Low | Confirmed | AED enroll | `enroll.go:84-91` writes the server's `ca_pem` without checking it against the pin. `os.WriteFile` keeps an existing file's mode. The token is passed as a CLI flag | Minor trust and permission gaps | Check the CA fingerprint; chmod or O_EXCL; read the token from an `AED_TOKEN` env var | S |
| F-66 (GO-21) | Low | Confirmed | AED queue accounting | `queue.go:42-45` `PushFront` · `q.items = q.items[:q.capacity]` without `dropped++` | Invisible telemetry loss; no backoff | Count drops; exponential backoff | S |
| F-67 (GO-22) | Low | Confirmed | Report HTML headers | `serve.go:410-415` `renderInlineHTML` sends no CSP or nosniff. `html/template` is used throughout (good) | Defence in depth | Add CSP and nosniff | S |
| F-68 (GO-23) | Low | Confirmed | jsanalysis loop | `jsanalysis/scanner.go:31-49` · `defer resp.Body.Close()` inside the loop. `!strings.Contains(scriptURL, baseDomain)` | Leaked connections; the third-party check is spoofable | Close per iteration; cap the count; match the hostname suffix | S |
| F-69 (GO-24, ARCH-15) | Low | Confirmed / Needs-test | ReconX image hygiene | `reconx.Dockerfile` uses tags, not digests. Unpinned apt `nmap curl`. `USER recon` + `cap_drop: [ALL]` vs `nmap.go:66-68` `-A` | Builds aren't reproducible. The "aggressive" profile likely degrades without raw sockets | Pin digests. Drop `-O` in the container, or document the limit | S |
| F-70 (GO-14) | Low | Confirmed | DNSSEC status | `internal/intel/dnspolicy.go:22-24,64-75` · `info.Validated = keys.AuthenticatedData` … `default: info.Status = "Not enabled"` | A DS lookup error shows as "Not enabled". The AD bit comes from unauthenticated UDP | Add an "unknown (lookup failed)" branch; document the AD caveat | S |
| F-71 (GO-15) | Low | Confirmed | SPF/DMARC/DKIM/MTA-STS correctness | `email.go:129-158`: SPF `visited` dedup undercounts lookups. `:174`: DMARC accepts `v=DMARC10`. `:347`: DKIM matches any TXT containing `p=`. `:488-491`: MTA-STS gets full points from the TXT record alone | Email-posture scores are optimistic | Count per evaluation; anchor the version tag; award partial points | S |
| F-72 (GO-25) | Info | Confirmed | DoH branch details | `feat/google-dns-doh:internal/dns/google.go:49-89,280-295` | No HTTPS check on `doh_endpoint`. Worst case is about 270 s with no overall deadline. `unquoteTXT` mishandles `\"`. An unknown provider silently falls back | Enforce HTTPS; `context.WithTimeout`; escape-aware unquote; log fallbacks | S |
| F-73 (TI-17) | Low | Likely | Allowlist breadth | `allowlist.py:103-113` `_domain_matches` · `self._exact.get(registrable_domain(domain))` | Tranco suppression covers every subdomain (e.g. `phish.docs.google.com`) | Suppress the exact name only; flag subdomains | S |
| F-74 (TI-18) | Low | Confirmed | Refang on non-network types | `ioc/defang.py:22` `(re.compile(r"\\\."), ".")`. `normalize.py:185-187` | Registry keys and filenames get altered | Refang only network types | S |
| F-75 (TI-19, TI-22) | Low | Confirmed | Partial-run atomicity | `collect.py:309-327`: ingest, doc mark, finish and rescore run as separate transactions. `share/integrations.py:241-251`: the run row stays "running" forever on cancel | Re-ingest double-counts `times_reported`; stuck "running" integration rows; duplicate sends | Catch `CancelledError`; sweep stale rows at startup | S |
| F-76 (TI-20) | Low | Needs-test | Cron catch-up and overlap | `worker.py:257-269`: no `run_at_startup`; 5-minute crons have 15-minute timeouts | Daily jobs are missed if the worker is down at their time; pushes may overlap | Redis lock per job; check "last success" at startup | S–M |
| F-77 (TI-23) | Low | Confirmed | ECS CIDR mapping | `share/sinks.py:316-317` · `ind["ip"] = v.split("/")[0]` | Netblocks are sent as a single IP | Skip them, or use a range field | S |
| F-78 (TI-25) | Low | Likely | AI grounding fallback | `ai.py:294-295` `_Ground.has` · `_flat(refang(raw)) in self.flat` | Grounding is a substring match, so `8.8.8.8` matches inside `128.8.8.88`. Drafts still need approval | Match on token boundaries | S |
| F-79 (DB-9) | Low | Likely | Missing FK indexes | `models.py:789` `Block.indicator_id` · `mapped_column(ForeignKey("indicators.id", ondelete="SET NULL"))`. Also `Enrichment.source_id`, `Asset.last_import_id`, `*.raw_document_id` | Cascading deletes are slow, including the retention job from F-17 | Add the indexes | S |
| F-80 (DB-10) | Low (design) | Confirmed | No DNS observation history in Postgres | `assets.py:228-260` · `if when >= last: a.details, a.last_seen, ... = ...` overwrites in place | DNS and IP change history lives only in ReconX SQLite/JSON, so IOC-to-asset correlation by IP can't be queried | Add an `asset_observations` table (asset, import, ip, rrtype, observed_at), indexed by IP | L |
| F-81 (DB-12, DB-13) | Low | Confirmed / Needs-test | Migration safety | `0015_query_tuning.py:25-45` · `op.drop_index(...)` then `op.create_index(...)`: no CONCURRENTLY, and the drop comes before the create. Downgrades are untested | Writes stall during the upgrade; downgrades are destructive | `postgresql_concurrently=True` inside `autocommit_block`; CI round-trip test | S |
| F-82 (DB-14, DB-15) | Info | Confirmed | Schema consistency | `models.py:708,725`: `Integer` PKs where the rest use `BigID`. String refs in `relationships` | Inconsistent types; orphan edges possible | Document or migrate | S |
| F-83 (FE-1) | Low | Needs-test | CSRF defence in depth | `auth.py:196-207` `same_origin` · `if origin is None: return True` | Requests carrying neither header pass. `SameSite=Strict` mitigates this (`webapp.py:215`) | Optional custom header or token | S |
| F-84 (FE-2, lead-downgraded) | Low | Likely | Untrusted `href` | `VulnView.tsx:152-154` · `<a href={r.url} target="_blank" rel="noopener noreferrer">`. Also `EntityView.tsx:153`, `Verify.tsx:337`, `FeedView.tsx:150`, `Integrations.tsx:305` | A `javascript:` URL from NVD, a feed or admin data. Blocked by CSP `script-src 'self'` (`webapp.py:53-56`) | `safeHref()` that allows http(s) only | S |
| F-85 (FE-4, FE-7) | Low | Confirmed | SSE handling | `Job.tsx:34-40` · `JSON.parse(m.data)` is unguarded; `es.onerror = () => es.close()`. `Math.max(...events.map(...))` is O(n²) | One transient drop leaves the page "running" forever | try/catch; poll job status on error; window the events | S |
| F-86 (FE-6, FE-5) | Low | Likely / Needs-benchmark | List truncation | `Alerts.tsx:202`, `Blocklist.tsx:34`, `Assets.tsx:43` · `useV1(..., { limit: 200 })`. `ScanView.tsx:27-28` filters all nodes on every keystroke | Anything beyond 200 alerts or assets is invisible in the UI | Offset paging; `useDebounced` | M |
| F-87 (FE-8) | Low | Confirmed | `dangerouslySetInnerHTML` | `Settings.tsx:874-877` `__html: setupData.qr_svg` (server-generated qrcode SVG) | Probably safe; the CSP mitigates | Render as `<img src="data:image/svg+xml...">` | S |
| F-88 (FE-9) | Low | Confirmed | Global refang | `web/src/lib/ioc.ts:6-23` `live()` is applied to every API string (`api.ts:29,155,377`) | Analyst prose and AI drafts get silently refanged into live IOCs (copy-paste risk) | Refang only IOC fields | M |
| F-89 (FE-10) | Low | Confirmed | 401/403 UX | `api.ts:20-30` | 403 shows as a generic error; parallel calls trigger `toLogin()` several times | Handle 403 explicitly; dedupe the redirect | S |
| F-90 (ARCH-12) | Low | Confirmed | Plain-HTTP enrichment | `internal/enrich/asn.go:72` · `baseURL: "http://ip-api.com/batch",` | Scanned IPs travel in cleartext; geo/ASN data can be poisoned | Use RIPEstat (already integrated) or HTTPS | S |
| F-91 (ARCH-13) | Low | Confirmed | Stale docs | §3.3. `THREAT_MODEL.md:3,22,112`; `README.md:154`; ADR 0014 `:21-22,43,45`; `docs/RECONX.md:178` contains a literal TAB from heredoc mangling | The team works from a wrong threat model | Refresh THREAT_MODEL with the ReconX, AED and OTel boundaries | S |
| F-92 (repo hygiene) | Info | Confirmed | Tracked binaries | `git ls-files`: `threatlens/UI-IDEA.png` (1.5 MB), `docs/planning/*.pdf` (3 files, ≤400 KB each) | Repo bloat. `reconx.exe`, `bin/`, `cache/` and `reports/` are correctly ignored. `reports/` holds third-party scan data on disk | Move to releases or LFS; treat `reports/` as sensitive | S |

F-14 and F-45 to F-47 are intentionally unused after deduplication.

---

## 6. Keep / Improve / Refactor / Replace / Remove

### Keep

| Item | Evidence |
|---|---|
| Python `SafeHttp` + `GuardedBackend`: connect-time IP pinning, per-hop redirect checks, decoded-size cap, `trust_env=False` | `net/guard.py:115-153`; `net/http.py:78-98, 261-307` |
| Auth core: scrypt with dummy-hash timing, SHA-256 API keys, `SameSite=Strict` HttpOnly cookie, `Sec-Fetch-Site` CSRF, TLP fail-closed, strict CSP, `safe_next` | `users.py`; `auth.py:196-207`; `webapp.py:53-56,210-216`; `tlp.py` |
| Idempotent ingestion (`ON CONFLICT`, unique `canonical_key`, `(indicator_id, source_id)`) and keyset cursors in TAXII and `share/select` | `collect.py:401-502`; `models.py:136,172,231`; `share/select.py:94` |
| Blocking design: expiry, guard at create, enforce and export, two-admin approval, TLP:RED never exported | `blocking.py` |
| Container hardening (read_only, cap_drop ALL, non-root, loopback-only publishing); `uv sync --frozen`; `npm ci`; lockfiles with hashes | compose `:26-29`; `Dockerfile:11,14,20` |
| Go: argv-only `exec.CommandContext`, `html/template`, bounded resolver concurrency, polite retry helper, monitor `RecoverInterrupted`, atomic 0600 writes | `nmap.go:105`; `report/html.go`; `intel/network.go:30-52`; `providers/httpretry.go`; `monitor/runner.go:132` |
| Overall shape: Python modular monolith + internal Go engine + SPA. No requirement justifies merging or splitting services | Single maintainer, self-hosted (`PRODUCT.md`; ADR 0001) |

### Improve

| Item | Evidence |
|---|---|
| Engine auth (F-01), Go dialer guard (F-02), compose networks and AED env (F-03), Redis auth + JSON serializer (F-06), collector exception and stale-feed handling (F-04, F-05) | §5.2 |
| Delivery guarantees: alert retries (F-30), SIEM cursor (F-29), revocations (F-43) | §5.3 |
| CI: Go paths, ReconX image scan, govulncheck, SHA-pinned actions (F-39); Postgres test run (F-38); clock injection (F-15) | §5.3 |

### Refactor

| Item | Evidence |
|---|---|
| Go/Python ownership (F-40). ReconX becomes a mostly stateless scan executor and report renderer: keys pushed from Argus, scheduling via arq, alerts via `share/alerts`, enrichment via `EnrichmentService` (one quota store) | `serve.go:65`; `notify.go`; `keystore.go`; `enrich/quota.py` |
| One DNS resolver instance injected into `intel.Collect` (F-23); lookups that return errors (F-21) | `pipeline.go:63` |

### Replace

Nothing. arq is in maintenance mode, but ADR 0001 limits the swap cost to `worker.py`, so revisit only if a needed feature is missing. Do **not** adopt Celery or dnspython from the untracked DNS doc: that would add a second queue and a third DNS stack with no requirement behind them (ADR 0001 `:18-19`; `threatlens/DNS/...:872,891`).

### Remove

- `nmap_args` from the HTTP path (F-07).
- The dead `./src:/app/src:ro` mount (compose `:146`).
- Stale `/ui` comments (`app.py:147,177`).
- The inert provider entries in `configs/config.yaml.example`, or wire up `config.Load` instead.
- `aed/schema.sql`, unless it gets wired.
- The orphan `eslint-disable` directive (eslint isn't installed).

---

## 7. Roadmap (P0–P3)

| ID | Pri | Problem | Evidence | Impact | Fix | Alternatives | Depends | Effort | Validate by |
|---|---|---|---|---|---|---|---|---|---|
| R-01 | **P0** | Engine has no auth | F-01 | RBAC/audit bypass; active scans | Env shared secret on all `/api/*`; Host allowlist; `/healthz` | mTLS api↔reconx (heavier) | — | S–M | Go httptest: no token → 403; Python `test_recon.py` sends the header |
| R-02 | **P0** | Flat network; AED inherits `.env` | F-03 | Lab-facing service holds all secrets | `backend` internal network; AED gets its own env and secret; drop `<<: *app` | Separate compose project for AED | — | S | `docker compose --profile aed config` shows no `POSTGRES_PASSWORD` in aed-gateway |
| R-03 | **P0** | Redis unauthenticated + pickle | F-06 | RCE from a Redis write | `requirepass` in `TL_REDIS_URL`; JSON serializer; unpublish 6379 | ACL users per service | R-02 | S | Worker/API tests pass with the JSON serializer; `redis-cli` without auth gets NOAUTH |
| R-04 | **P0** | Collector exceptions bypass backoff | F-04 | Provider-ban risk; invisible failures | Catch-all into `_fail`; always advance `next_run_at` | — | — | S | New unit test (Feodo `[null]`) asserts `next_run_at` advanced and a failure recorded |
| R-05 | **P0** | Unchanged feeds expire live IOCs | F-05 | Silent intel loss | Bump `last_seen` on this source's sightings for unchanged/304 | Per-source "listed-as-of" column | — | M | 30-day clock test: indicator stays `active` |
| R-06 | **P0** | CI red (clock bombs) | F-15 (2 failures executed) | Can't trust CI | `now=` parameter through `daily_scoring` and `reapply_allowlist` | freezegun in fixtures | — | S | Full pytest green regardless of date |
| R-07 | P1 | Go active modules and webhooks unguarded; no server-side scope | F-02, F-07 | SSRF and internal scanning | Shared guarded dialer; remove `nmap_args` from HTTP; engine scope allowlist; record `authorized` in audit | Filtering egress proxy (new infra; not recommended) | R-01 | M | Loopback httptest targets refused; redirect-to-loopback refused |
| R-08 | P1 | Credential headers sent on cross-origin redirect | F-08, F-44 | Key leak | Strip headers on origin change | Disable redirects for keyed requests | — | S | MockTransport test |
| R-09 | P1 | 2FA overwrite; secrets stored in plaintext | F-09, F-10 | Account takeover; larger DB-leak impact | Re-auth for 2FA changes; seal TOTP and SSO secrets | — | — | S–M | New tests; DB column holds Fernet tokens |
| R-10 | P1 | Delivery guarantees | F-29, F-30, F-43, F-32 | Lost alerts and lost intel downstream | Retry undelivered; don't advance past failures; revocations; tuple cursors | Outbox table | — | M | Sink-failure tests |
| R-11 | P1 | No retention | F-17, F-79 | Disk exhaustion | Retention cron + FK indexes | Partitioning (later) | — | M | Row and file counts stay bounded in a test |
| R-12 | P1 | CI gaps | F-39, F-38 | Undetected vulns; Postgres-only bugs | Go paths, govulncheck, ReconX Trivy/SBOM; full suite on Postgres; SHA-pinned actions | — | — | S–M | CI green with the new jobs |
| R-13 | P1 | `main` lacks the hardening work | F-60 | Users install a stale `main` | PR after P0 lands | — | R-01..R-06 | S | CI green on main |
| R-14 | P2 | IOC canonicalization | F-12, F-74 | Dedup and guard bypass | Fold mapped v6; reject scope ids; IDNA2008 | — | — | S–M | Unit tests |
| R-15 | P2 | DNS correctness | F-21, F-22, F-23, F-70, F-71, F-20 | Wrong DNS posture results | Propagate errors; TCP fallback; injected resolver; DNSSEC "unknown" state; correct SPF counting; takeover candidates | Merge DoH PR #1 first (it adds the resolver interface) | PR #1 | M | `internal/dns` tests (currently zero) |
| R-16 | P2 | Engine robustness | F-13, F-24, F-27, F-28 | Engine crash or memory exhaustion | Server timeouts; body caps; semaphore; recover; SQLite pragmas | — | R-01 | S–M | Go tests with `-race` |
| R-17 | P2 | Feed robustness | F-16, F-25, F-26, F-31 | Worker OOM; feed DoS | Streamed gunzip with caps; `to_thread`; tolerant CSV parsing; per-origin catch | — | R-04 | S–M | Hostile-fixture tests |
| R-18 | P2 | Blocking false-positive lifecycle | F-33, F-50 | False positives stay on firewalls | Auto-lift on fp; unique live block; `kind:id` actors | — | — | M | Block → fp → export test |
| R-19 | P2 | Proxy/TLS deployment story | F-41, F-59 | Cookie issued without `Secure` | `TL_COOKIE_SECURE`; forwarded IPs; HSTS; prod fail-fast | Ship an nginx reference config | — | S | Inspect Set-Cookie behind nginx |
| R-20 | P3 | Go/Python ownership | F-40, F-63 | Duplicate maintenance | Incremental: keys from Argus, then alerts via Python, then scheduling via arq | Leave as is and accept the cost | R-01, R-07 | L | Feature parity tests; one quota store |
| R-21 | P3 | No DNS observation history model | F-80 | Can't correlate IOCs with asset history | `asset_observations` table | Keep the history in ReconX SQLite | R-15 | L | Migration plus queries |
| R-22 | P3 | AED persistence and identity | F-37, F-11, F-56, F-64..F-66 | Lab data loss; impersonation | Wire the Postgres store or document it; proxy secret; validate ids | Freeze AED during discovery | R-02 | M | Lab restart test |
| R-23 | P3 | No frontend tests | FE test inventory | No regression net | Vitest for `safeNext` and `refang`; Playwright for login+2FA, active-scan authorization and block enforce | — | — | M | CI job |
| R-24 | P3 | Stale docs | F-91, F-42 | Wrong mental model | Update THREAT_MODEL, the README security section, ADR 0014, AED.md and the RECONX tree | — | R-01..R-03 | S | Doc review |

---

## 8. Recommendations

### Top 10

1. Authenticate the ReconX engine with an env shared secret and stop serving the token (R-01).
2. Segment the compose network and strip the AED gateway's env (R-02).
3. Add Redis auth and a JSON arq serializer (R-03).
4. Route every collector exception through `_fail` (R-04).
5. Refresh `last_seen` on unchanged feeds (R-05).
6. Make the scoring jobs clock-injectable so CI goes green (R-06).
7. Add a guarded Go dialer for active modules and webhooks, and remove `nmap_args` from HTTP (R-07).
8. Strip credentials on cross-origin redirects (R-08).
9. Retry undelivered alerts, fix the SIEM cursors and send revocations (R-10).
10. Add a retention job and FK indexes (R-11).

### Quick wins (S, under a day each)

- R-04, R-06, R-08.
- `trust_env=False` (F-57).
- Remove `nmap_args` from the HTTP path (F-07).
- Catch `BadZipFile` (F-31).
- Streamed gunzip for EPSS (F-16).
- `permissions:` in `build.yml` and SHA-pinned actions (F-39).
- Fix `AED.md:28` (F-42).
- `safeHref` (F-84).

### Foundational changes

- Network segmentation and engine auth (R-01 to R-03).
- Full test suite on Postgres (F-38).
- Retention (R-11).
- Go/Python ownership plan (R-20).

### Postpone

- AED feature work (lab track; discovery phase).
- DNS observation history model (R-21).
- Wildcard detection and multi-resolver comparison (planned, no requirement yet).
- New connectors.
- Replacing arq.

### What NOT to do

- Don't rewrite ReconX into Python, or the reverse.
- Don't add Celery, Kafka, Neo4j or a service mesh. No stated requirement calls for them, and the flat-network and auth fixes solve the actual risks inside compose.
- Don't adopt the untracked DNS research doc's stack wholesale.
- Don't chase coverage numbers with SQLite-only tests; prefer Postgres runs.
- Don't merge to `main` before the P0 items land.

---

## 9. ECC mapping and workflow

| Task | Installed agent | Installed skill | Benefit |
|---|---|---|---|
| Engine auth, SSRF dialer, Redis/compose hardening | `ecc:security-reviewer` | `ecc:security-review`, `ecc:security-scan`, `cso` (gstack) | Second pair of eyes on each P0 diff |
| Go engine fixes (F-01, F-02, F-13, F-21..F-28) | `ecc:go-reviewer`, `ecc:go-build-resolver` | `ecc:go-review`, `ecc:go-test`, `ecc:golang-testing`, `ecc:golang-patterns` | Idiomatic fixes; `-race` table tests |
| Collector, scoring and share fixes | `ecc:python-reviewer`, `ecc:fastapi-reviewer`, `ecc:silent-failure-hunter` | `ecc:python-review`, `ecc:fastapi-review`, `ecc:python-testing`, `ecc:error-handling` | Exception-path and swallowed-error coverage (the F-04 class) |
| Retention, indexes, migrations | `ecc:database-reviewer` | `ecc:database-migrations`, `ecc:postgres-patterns` | Safe `CONCURRENTLY` migrations; batched deletes |
| Frontend: `safeHref`, SSE, paging | `ecc:typescript-reviewer`, `ecc:react-reviewer` | `ecc:react-review`, `ecc:react-testing`, `ecc:frontend-patterns` | First frontend unit tests |
| E2E critical flows (login+2FA, active-scan authorization, block enforce) | `ecc:e2e-runner` | `ecc:e2e-testing`, `ecc:browser-qa`, `qa-only` (gstack) | Regression net for security-relevant UI |
| Test strategy and coverage gaps | `ecc:tdd-guide`, `ecc:pr-test-analyzer` | `ecc:tdd-workflow`, `ecc:test-coverage`, `ecc:verification-loop`, `ecc:quality-gate` | Tests first for each P0 fix |
| Architecture / ownership refactor (R-20) | `ecc:architect`, `ecc:code-architect`, `ecc:planner` | `ecc:architecture-decision-records`, `ecc:plan`, `ecc:hexagonal-architecture` | ADR for the Go/Python ownership split |
| Compose and CI hardening | `ecc:architect` | `ecc:docker-patterns`, `ecc:deployment-patterns`, `ecc:web-perimeter-owasp-2025-audit` | Network and secret layout; CI pinning |
| Docs refresh | `ecc:doc-updater` | `ecc:update-docs`, `ecc:update-codemaps`, `document-release` (gstack) | Threat model and ADR updates |
| Final review per PR | `ecc:code-reviewer` | `ecc:code-review`, `review` (gstack) | Pre-merge gate |

**Useful but not installed** (this audit installed nothing):
- `govulncheck` and `golangci-lint` CLIs.
- OWASP ZAP baseline (tracker WS11-12).
- CodeQL workflow.
- Dependabot/Renovate config.
- Playwright browsers: presence unverified; `e2e-runner` falls back to them.

**Lightweight workflow per roadmap item:**

1. **Research:** read the cited `file:line` (`ecc:code-explorer`).
2. **Design:** a short ADR when ownership changes (`ecc:architect` + `architecture-decision-records`).
3. **Review:** `plan-eng-review`.
4. **Implement:** tests first (`ecc:tdd-guide`).
5. **Test:** `go test -race ./...`, `pytest` (including Postgres), `tsc`.
6. **Security Review:** `ecc:security-reviewer` on the diff.
7. **Document:** update THREAT_MODEL/ADR, the tracker (`data/tracker-data.js`) and the changelog.

---

## 10. Open questions and unverified assumptions

1. **arq overlap:** does `cron(..., unique=True)` prevent overlapping runs across time slots (F-76)? Are killed jobs re-queued? The arq source wasn't read for this.
2. **F-01(c) exploitability:** DNS rebinding against a standalone `reconx serve`. The code has no Host check, but this wasn't tested in a browser.
3. **F-11 exposure:** it's unknown whether operators publish the AED gateway without the mTLS proxy. No reference proxy config exists in the repo.
4. **nmap `-A` as uid 10001 with `cap_drop: ALL`** (F-69): degradation not tested.
5. **OTX ordering** (F-44): whether pulses come back newest-first needs a live key to check.
6. **Unreviewed modules** may repeat the F-04 exception-tuple and F-25 size-bound patterns (§2):
   - Python: `share/taxii.py`, `share/stix.py`, `enrich/reputation.py`, `kb/attack.py`, `kb/link.py`, `kb/osv.py`, `dashboard.py` (50 `.all()`/`order_by` hits), `cli.py`, `products/build.py`.
   - Go: `internal/intel/build.go`, `classify.go`, `history.go`, `monitor/alerts.go`.
7. **Change detection:** `internal/history` diff correctness wasn't reviewed beyond function names.
8. **Production Python version:** if it's older than 3.13, `ipaddress` behaviour changes the details of F-12, but not its conclusion. The local `.venv` was used for tests; its version was not recorded beyond the TI agent's note of 3.13.
9. **CI state on `main`:** the run history wasn't visible. Is CI currently green?
10. **Tracker update:** the standing tracker rule (update after any Argus work) conflicts with this audit's single-file rule. The tracker was not touched. Once the user approves, a change-log entry should be added to `data/tracker-data.js` and `TRACKER.md`.
11. **Retention intent:** is unbounded raw-feed archiving a deliberate evidence-preservation choice? If so, F-17 becomes "document it and add size alarms" rather than "purge".
12. **Placement of this report:** it sits at the repo root as requested. The repo convention (keep root clean; docs under `docs/`) suggests moving it to `docs/implementation/` after review.

---

## 11. Appendix: exact file references (most cited)

### ReconX engine
- `internal/cli/serve.go:65,69,100-116,129-132,150-154,191,196,220-223,287,349,401-403,823-826`
- `internal/cli/pipeline_run.go:25-40,81,121,148-177,232-237`
- `internal/cli/active_pipeline.go:25-120`
- `internal/cli/authorize.go:31-54`
- `deploy/reconx.Dockerfile:7,20,30,35`

### Go modules
- `internal/modules/nmap/nmap.go:66-68,95-110,320-332`
- `internal/modules/httprobe/prober.go:28-39,88`
- `internal/modules/crawler/crawler.go:63-71,218`
- `internal/modules/jsanalysis/scanner.go:31-49`
- `internal/monitor/notify.go:16-25,125-143`
- `internal/monitor/runner.go:39-106,132`
- `internal/storage/sqlite.go:37,70-88,124-130`

### DNS
- `internal/dns/resolver.go:65-68,72-119,127-153`
- `internal/intel/dnspolicy.go:18-77`
- `internal/intel/email.go:129-174,347,355-369,488-491`
- `internal/intel/network.go:89-101`
- `feat/google-dns-doh:internal/dns/resolver.go:35-50,139-156`
- `feat/google-dns-doh:internal/dns/google.go:28-295`
- `feat/google-dns-doh:internal/dns/factory.go:16-24`

### Python network and auth
- `threatlens/src/threatlens/net/guard.py:23-61,85-153`
- `net/http.py:78-98,139-147,210-307`
- `recon.py:55-120`
- `recon_api.py:61-67,101-140,280`
- `webapp.py:53-56,185-218`
- `auth.py:69,196-207`
- `users.py:32,205-212`
- `argus_api.py:836-880,960-977,996-1040`

### Python collection and scoring
- `collect.py:202-212,236-345,394-502,683,735-757`
- `worker.py:49,95-106,240-271`
- `jobs.py:100-111,141`
- `connectors/base.py:134-137`
- `connectors/feeds.py:140-148,351-371`
- `connectors/custom.py:265-266,324-336,406`
- `kb/epss.py:38-41`
- `ioc/normalize.py:74-105,185-187`
- `blocking.py:208-213,297-298,379,566-580`
- `scoring/model.py:116,153-154`
- `scoring/store.py:116-122,327,419-423`

### Python share, AED and data
- `share/select.py:62-63,94`
- `share/sinks.py:302-337,395-397`
- `share/integrations.py:241-251,282-290`
- `share/alerts.py:218-229,449-455,513-516`
- `detect/retro.py:70-79`
- `allowlist.py:103-113,194-207`
- `rawstore.py:35-44`
- `aed/serve.py:56-62`
- `aed/config.py:31`
- `aed/gateway.py:42-45,174-175`
- `models.py:107-126,136,150-155,172,231,445-457,708,725,789,806-813`
- `argus_intel.py:140-152`
- `argus_views.py:108-112`
- `api/v1.py:41-42,337-348`
- `assets.py:228-282`
- `migrations/versions/0015_query_tuning.py:25-55`

### Tests
- `tests/conftest.py:30,51`
- `tests/test_collect.py` (`Clock`, `test_allowlist_changes_are_reapplied`)
- `tests/test_feedback.py:315-319`
- `tests/integration/test_stack.py` (8 tests)

### Deploy and CI
- `threatlens/docker-compose.yml:7-30,50-62,89-99,128-169`
- `threatlens/Dockerfile:11,14,20,44`
- `.github/workflows/build.yml:1-27,48`
- `.github/workflows/threatlens.yml:6-11,22-23,75-124`

### Web
- `web/src/lib/api.ts:20-30,143-160,368-377`
- `web/src/lib/ioc.ts:6-23`
- `web/src/pages/Job.tsx:34-48`
- `web/src/pages/Settings.tsx:874-877`
- `web/src/pages/Login.tsx:51-66`
- `web/src/pages/VulnView.tsx:152-154`

### Docs
- `README.md:40-61,154-155`
- `threatlens/docs/THREAT_MODEL.md:3,14-23,111-112`
- `threatlens/docs/AED.md:3-5,28`
- ADR 0014 `:21-22,43,45`
