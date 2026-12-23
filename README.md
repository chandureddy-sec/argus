<div align="center">

<a href="#start-in-2-minutes">
  <img src="docs/assets/argus-hero.svg" alt="Argus — Self-hosted VAPT, SAST, Threat Intel and SIEM platform" width="100%" />
</a>

<br />

<p>
  <img src="https://img.shields.io/badge/Python-3.12-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python 3.12" />
  <img src="https://img.shields.io/badge/Go-1.26-00ADD8?style=for-the-badge&logo=go&logoColor=white" alt="Go 1.26" />
  <img src="https://img.shields.io/badge/React-18-0EA5E9?style=for-the-badge&logo=react&logoColor=white" alt="React 18" />
  <img src="https://img.shields.io/badge/PostgreSQL-16-4169E1?style=for-the-badge&logo=postgresql&logoColor=white" alt="PostgreSQL 16" />
  <img src="https://img.shields.io/badge/MISP-3.0-8B5CF6?style=for-the-badge" alt="MISP 3.0" />
  <img src="https://img.shields.io/badge/Docker-Ready-10B981?style=for-the-badge&logo=docker&logoColor=white" alt="Docker Ready" />
</p>

<p>
  <a href="#how-argus-works"><strong>Workflow</strong></a> &nbsp;·&nbsp;
  <a href="#what-you-get"><strong>Features</strong></a> &nbsp;·&nbsp;
  <a href="#architecture"><strong>Architecture</strong></a> &nbsp;·&nbsp;
  <a href="#start-in-2-minutes"><strong>Quick Start</strong></a> &nbsp;·&nbsp;
  <a href="#security-by-default"><strong>Security</strong></a> &nbsp;·&nbsp;
  <a href="#documentation"><strong>Docs</strong></a>
</p>

</div>

---

## How Argus works

<img src="docs/assets/argus-workflow.svg" alt="Argus 5-step workflow: Discover, Scan code, Enrich and share, Detect, Respond" width="100%" />

---

## What you get

<table>
  <tr>
    <td width="50%" valign="top">
      <h3>🟢 Attack surface (VAPT)</h3>
      Map domains, IPs, services, and lookalike domains passively using OSINT, track drift with monitors, and run authorised active scans when approved.
    </td>
    <td width="50%" valign="top">
      <h3>🔵 Unified SAST studio</h3>
      Run <b>Semgrep</b>, <b>Trivy</b>, and <b>SonarQube</b> together on a <code>.zip</code>, HTTPS Git repo, or Argus itself. Duplicates merge automatically into one clean report.
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <h3>🟣 Threat intel &amp; MISP v3.0</h3>
      Ingest 20+ feeds (CISA KEV, NVD, OSV, ATT&amp;CK, abuse.ch, OTX), score IOCs <b>0–100</b> with clear reasons, and browse/pull/push directly with <b>MISP</b> and <b>TAXII 2.1</b>.
    </td>
    <td width="50%" valign="top">
      <h3>🟡 SIEM &amp; detections</h3>
      Normalize logs to <b>OCSF</b> with Syslog and DLQ support, run sliding-window alert correlation, and generate Sigma, Suricata, YARA, and Wazuh rules.
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <h3>🔴 Response &amp; blocklists</h3>
      Build evidence-backed cases (HTML, PDF, Markdown), route TLP-aware alerts to Slack/Teams/Telegram/email, and publish dual-admin firewall blocklists.
    </td>
    <td width="50%" valign="top">
      <h3>⚡ One calm workspace</h3>
      Fast dark &amp; light Obsidian Slate &amp; Emerald UI, global search, threat map, 2FA (TOTP), role-based access, and zero mandatory SaaS lock-in.
    </td>
  </tr>
</table>

---

## Architecture

<img src="docs/assets/argus-architecture.svg" alt="Argus system architecture: core Docker stack and optional SonarQube and MISP overlays" width="100%" />

---

## Start in 2 minutes

> Runs locally on **`127.0.0.1` only**. Put a TLS reverse proxy in front before exposing Argus to a network.

<details open>
<summary><strong>🪟 Windows (PowerShell)</strong></summary>

```powershell
git clone https://github.com/chandureddy-sec/argus.git
cd argus\threatlens
.\tl up                       # creates .env, builds and starts Argus
.\tl user "your name" admin   # creates your admin login
```

Open **`http://127.0.0.1:8000/app/`** and turn on 2FA under **Settings → Two-Factor & SSO**.

</details>

<details>
<summary><strong>🐧 Linux / macOS</strong></summary>

```bash
git clone https://github.com/chandureddy-sec/argus.git
cd argus/threatlens
cp .env.example .env
# Set POSTGRES_PASSWORD, REDIS_PASSWORD, RECONX_API_TOKEN, and TL_SECRET_KEY
docker compose up -d --build --wait
docker compose exec api threatlens users create "your name" --role admin
```

</details>

<details>
<summary><strong>➕ Optional: SonarQube &amp; self-hosted MISP v3.0</strong></summary>

Both run as separate Compose overlays so they only use RAM when you want them.

```bash
# SonarQube (in-app SAST code quality)
docker compose -f threatlens/docker-compose.sonar.yml up -d

# Self-hosted MISP v3.0 (requires MISP_* values in threatlens/.env)
docker compose -f threatlens/docker-compose.misp.yml --env-file threatlens/.env up -d --wait
```

Point `TL_SONAR_*` and `TL_MISP_*` in `threatlens/.env` at the running services, then recreate `api`:

```bash
docker compose -f threatlens/docker-compose.yml up -d --no-deps --force-recreate api
```

</details>

---

## Security by default

- **No SSRF** — Both Python (`SafeHttp`) and Go (`netguard`) block private, loopback, link-local, and cloud-metadata IPs.
- **TLP 2.0 everywhere** — Readers see only what their clearance allows; `TLP:RED` never leaves Argus.
- **Safe SAST staging** — ZIP uploads block Zip Slip and bombs; Git clones allow `https://` public IPs only; Semgrep runs `--metrics=off`.
- **Hardened runtime** — Non-root users, `read_only: true` containers, dropped capabilities, fail-closed secrets, dual-admin blocklists, and append-only audit logs.

---

## Development

```bash
# Python API & worker          # Go ReconX engine          # React UI
cd threatlens                  go test ./...               cd web
uv run pytest -q                                           npm ci
uv run ruff check src tests                                npm run typecheck
uv run mypy                                                npm run build
```

Run `gitleaks protect --staged --no-banner --redact` before committing.

---

## Documentation

| Area | Links |
|---|---|
| **Architecture** | [Overview](https://github.com/chandureddy-sec/argus/blob/style/ui-premium/docs/README.md) · [SPEC](https://github.com/chandureddy-sec/argus/blob/style/ui-premium/docs/architecture/SPEC.md) · [CONSTRAINTS](https://github.com/chandureddy-sec/argus/blob/style/ui-premium/docs/architecture/CONSTRAINTS.md) · [DESIGN](https://github.com/chandureddy-sec/argus/blob/style/ui-premium/docs/architecture/DESIGN.md) |
| **Components** | [ReconX (Go)](docs/RECONX.md) · [ThreatLens (Python)](threatlens/README.md) · [Web UI (React)](web/README.md) |
| **Security & Data** | [Threat Model](threatlens/docs/THREAT_MODEL.md) · [Data Sources](threatlens/docs/SOURCES.md) · [Integrations](threatlens/docs/INTEGRATIONS.md) · [ADRs](threatlens/docs/adr/) |

<br />

<div align="center">
  <img src="https://img.shields.io/badge/Argus-Private%20%26%20Actively%20Developed-111827?style=flat-square" alt="Status" />
</div>
