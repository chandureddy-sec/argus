# Argus → Wazuh Full Parity Plan, Build Spec & Scorecard

**Decision (2026-11-27):** build the **complete Wazuh feature set inside Argus**, keeping Argus's
outside-in strengths (threat intelligence + external attack-surface recon). The builder reviews this plan
and uses it to **measure build progress against Wazuh before any coding starts.**
**STATUS: PLAN ONLY — no build started. Parity = 0% (0 / 300 task-points built).**

How to use this doc:
- **Part 1** — summary, architecture, how parity is scored.
- **Part 2** — the **detailed build specification**: every Wazuh capability → reference behavior, concrete
  build tasks (each 1 point), and acceptance criteria. This is where the real plan lives.
- **Part 3** — phase sequence. **Part 4** — architecture decisions. **Part 5** — scorecard summary.
  **Part 6** — open decisions + honest notes.
- Each build task is a checkbox `[ ]`. **Parity % = checked task-points ÷ 300.** Only check a task when it
  is built **and** verified (a commit is not evidence).

Status legend per capability: ⬜ not started · 🟦 partial · ✅ complete · ➖ adjacent (Argus already has an
equivalent; excluded from the denominator so the number means "how much of *Wazuh* we rebuilt").

---

# PART 1 — Overview

## 1.1 Baseline (what we are matching)
Wazuh = unified XDR + SIEM, OSSEC-derived. Three tiers: **agent** (per endpoint) → **server/manager**
(decode + rules + response) → **indexer** (OpenSearch) + **dashboard**. Inside-out: watches what happens
*on* hosts/cloud. Grounded from github.com/wazuh/wazuh + documentation.wazuh.com (2026-11-27): ~17.9k stars,
~54k commits, GPLv2 (engine AGPLv3). Argus today is outside-in (no host agents; ingests/produces TI, scans
external surface). Parity = Argus grows the whole inside-out half and keeps its outside-in half.

## 1.2 Target architecture (added on top of today's Argus)
```
 ENDPOINT AGENT (new, Go)                      EXISTING ARGUS (keep)
  log collection · FIM · syscollector ·        ThreatLens (TI feeds, scoring, enrich, STIX/TAXII)
  SCA · rootcheck · active-response client      ReconX (external recon) · Postgres (TI/assets/config)
        │ TLS enroll + buffer                             ▲ correlation (assets↔hosts, TI↔events)
        ▼                                                 │
 SERVER / MANAGER (new)                                   │
  ingest · decoders · rules engine ·  ─────────┬──────────┴──────┬──────────────┬───────────────┐
  alerting · integrator · wodles · API         ▼                 ▼              ▼               ▼
        │                                  EVENT STORE        VULN MODULE    SCA/COMPLIANCE   ACTIVE RESPONSE
        ▼                                  (OpenSearch)       (reuse CVE KB) (CIS + packs)    (orchestrator)
 DASHBOARD = Argus React UI + new modules (Security events, FIM, Vuln, SCA, Compliance, MITRE, Cloud, Agents)
```

## 1.3 How parity is scored
- Every build task in Part 2 = **1 task-point**. Total = **300**. Built today = **0 → 0%**.
- Per-capability status rolls up its tasks. Per-phase and total % reported each checkpoint.
- `➖ adjacent` capabilities are listed for context but their tasks are **not** in the 300 (keeps the number
  honest: it answers "how much of Wazuh did we rebuild," not "how good is Argus overall").

---

# PART 2 — Detailed build specification

## W-1 Endpoint agent  (56 pts)

### W-1.1 Cross-OS agent core  (10 pts) ⬜
*Wazuh:* one agent binary per OS (Linux, Windows, macOS, Solaris, AIX, HP-UX); modular daemons; local config.
- [ ] Agent skeleton (Go), config loader, module scheduler, local logging
- [ ] Linux build + service unit
- [ ] Windows build + service + eventlog hooks
- [ ] macOS build + launchd
- [ ] Module manager (enable/disable FIM, SCA, syscollector, logcollector, rootcheck per config)
- [ ] Local buffering + backpressure when server unreachable
- [ ] Graceful config reload
- [ ] Agent-side metrics/health self-report
- [ ] Packaging: deb/rpm/msi/pkg
- [ ] Solaris/AIX/HP-UX builds (long tail; may defer)
*Parity when:* a configured agent runs as a service on Linux+Windows+macOS, survives server outages, reloads config.

### W-1.2 Log collection  (8 pts) ⬜
*Wazuh:* logcollector reads files, journald, Windows eventchannel/eventlog, syslog, and command output.
- [ ] Tail log files (rotation-aware, position tracking)
- [ ] journald reader (Linux)
- [ ] Windows eventchannel + classic eventlog
- [ ] Syslog listener (UDP/TCP) for the agent host
- [ ] Command/log output collector (run cmd, capture, forward)
- [ ] Multiline event assembly
- [ ] Per-source throttling / anti-flood
- [ ] Forward normalized envelope to server
*Parity when:* files, journald, Windows events and command output all reach the server as structured events.

### W-1.3 Secure channel, enrollment, keys  (6 pts) ⬜
*Wazuh:* agent enrolls, gets a key, AES/TLS channel to the server (1514), buffering + anti-flooding.
- [ ] Enrollment protocol (agent requests, server issues key/identity)
- [ ] Mutual-TLS transport, reconnect/backoff
- [ ] Key storage + rotation
- [ ] Message framing + compression
- [ ] Anti-flood / rate caps
- [ ] Reuse/extend the AED gateway seed for the server side
*Parity when:* a fresh agent self-enrolls over TLS and streams events reliably.

### W-1.4 File Integrity Monitoring  (8 pts) ⬜
*Wazuh:* scheduled + realtime FIM, who-data (who changed it) via audit; content/perms/owner/attrs/hash diffs.
- [ ] Baseline scan (hash + metadata) of configured paths
- [ ] Scheduled re-scan + diff (added/modified/deleted)
- [ ] Realtime watch (inotify Linux / ETW or ReadDirectoryChanges Windows / FSEvents macOS)
- [ ] Who-data (auditd on Linux; audit API on Windows)
- [ ] Report content, permissions, ownership, attributes, hash changes
- [ ] Ignore/tune rules + large-file handling
- [ ] Windows registry integrity
- [ ] FIM events → server pipeline
*Parity when:* a file change on an agent produces an alert naming what changed and (where supported) who did it.

### W-1.5 Syscollector (inventory)  (6 pts) ⬜
*Wazuh:* periodic inventory of hardware, OS, packages, processes, ports, network interfaces.
- [ ] Hardware + OS facts
- [ ] Installed packages (deb/rpm/msi/brew) — **feeds W-5 vuln correlation**
- [ ] Running processes
- [ ] Open ports / listeners
- [ ] Network interfaces + routes
- [ ] Inventory store + change tracking
*Parity when:* each agent's inventory is queryable and drives vulnerability correlation.

### W-1.6 Rootcheck / anomaly  (5 pts) ⬜
*Wazuh:* rootkit, trojan, hidden process/port, and policy-anomaly detection.
- [ ] Rootkit/trojan signature scans
- [ ] Hidden process detection
- [ ] Hidden port detection
- [ ] System policy anomalies (suid, world-writable, etc.)
- [ ] Rootcheck events → pipeline
*Parity when:* planted test rootkit indicators + hidden procs are flagged.

### W-1.7 Active-response client  (4 pts) ⬜ (gated)
*Wazuh:* agent executes response scripts on command (firewall-drop, disable account, custom).
- [ ] Response-script runtime on agent
- [ ] Built-in scripts (firewall-drop, disable-account, restart-service)
- [ ] Timed rollback
- [ ] Signed command auth from server
*Parity when:* server can trigger and roll back a response on an agent (guardrail-gated for real endpoints).

### W-1.8 Agent self-upgrade  (3 pts) ⬜
*Wazuh:* remote agent upgrade via signed packages (WPK).
- [ ] Signed upgrade package format
- [ ] Server-pushed upgrade command
- [ ] Safe apply + rollback on failure
*Parity when:* an agent upgrades itself on command and rolls back a bad upgrade.

## W-2 Server / manager core  (40 pts)

### W-2.1 Agent-comms ingest  (6 pts) ⬜
*Wazuh:* remoted receives agent data, manages sessions, queues to analysis.
- [ ] TLS listener + session manager (on AED gateway)
- [ ] Per-agent queues + fair scheduling
- [ ] Backpressure + overload protection
- [ ] Agent registry (status, last-seen, groups)
- [ ] Horizontal-scale-ready (stateless front, shared store)
- [ ] Metrics (events/s, lag)
*Parity when:* thousands of agents can connect and stream without loss.

### W-2.2 Decoders  (10 pts) ⬜
*Wazuh:* decoders parse raw logs into normalized fields; nested/sibling decoders; big built-in library.
- [ ] Decoder format (adopt Wazuh-compatible syntax)
- [ ] Decoder engine (prematch, regex/pcre, field extraction, parent/child)
- [ ] Decoder loader + hot reload
- [ ] Core decoder set: syslog, sshd, sudo, pam, kernel/audit
- [ ] Web servers (apache, nginx)
- [ ] Windows security/eventchannel
- [ ] Firewall/network device decoders
- [ ] Cloud/JSON decoders
- [ ] Decoder test harness (sample log → expected fields)
- [ ] Import path for Wazuh community decoders
*Parity when:* representative logs across OS/app/network decode into the expected normalized fields.

### W-2.3 Rules engine  (10 pts) ⬜
*Wazuh:* rules match decoded events → level/severity/groups; frequency + correlation; MITRE/compliance tags.
- [ ] Rule format (Wazuh-compatible: id, level, if_sid, field matches, groups)
- [ ] Matching engine (field predicates, regex, if_sid chains)
- [ ] Severity levels (0–15) + grouping
- [ ] Frequency/correlation rules (N events in T seconds, same-field)
- [ ] Stateful composite rules
- [ ] MITRE ATT&CK tagging on rules
- [ ] Compliance tagging (PCI/HIPAA/GDPR/NIST/TSC/GPG13) on rules
- [ ] Rule test harness + hot reload
- [ ] Consume Argus-generated rules (Argus already emits Wazuh rules)
- [ ] Import path for Wazuh community rulesets
*Parity when:* decoded events raise correctly-leveled, tagged alerts; frequency rules fire on brute-force-style patterns.

### W-2.4 Alerting pipeline  (5 pts) ⬜
*Wazuh:* alerts written to store + forwarded; dedup; severity routing.
- [ ] Alert record model (event, rule, level, agent, MITRE, compliance)
- [ ] Write to event store (W-3) + alert index
- [ ] Dedup / aggregation
- [ ] Severity routing to integrator (W-10) + active response (W-9)
- [ ] Extend Argus's existing TI alert pipeline rather than a parallel one
*Parity when:* a matched rule produces a stored, routable, deduped alert.

### W-2.5 Manager API + RBAC  (0 pts) ➖
*Wazuh:* API (55000) with RBAC. **Argus already has a FastAPI API + API-key/user RBAC + TLP clearance.** Extend
the existing API with agent/event/rule endpoints; no from-scratch build. (Adjacent — excluded from the 300.)

## W-3 Indexer / storage  (8 pts)

### W-3.1 Event store (OpenSearch)  (8 pts) ⬜
*Wazuh:* OpenSearch indexer stores events/alerts; index templates; ISM retention; search API.
- [ ] Stand up OpenSearch alongside Postgres (compose + prod notes)
- [ ] Index templates (events, alerts, inventory, FIM, SCA, vuln)
- [ ] Ingestion writer from the alert/event pipeline
- [ ] Query layer for the dashboard (search, aggregations, time filters)
- [ ] ISM lifecycle / retention / rollover
- [ ] Backup/restore of indices
- [ ] Secure the indexer (TLS, auth, least-priv)
- [ ] Capacity/sizing guidance
*Parity when:* host events/alerts are searchable at SIEM volume with retention policies.

## W-4 Dashboard shell  (5 pts)
*(Individual modules are W-14; this is the chrome for host data.)*

### W-4.1 Security-events explorer  (3 pts) ⬜
- [ ] Event search UI (query, time range, fields, timeline)
- [ ] Drill-down to raw event + decoder/rule provenance
- [ ] Saved searches + export
### W-4.2 Agents overview  (2 pts) ⬜
- [ ] Agent list (status, group, last-seen, version, OS)
- [ ] Agent health + enrollment management
*Parity when:* an analyst can browse host events and manage agents from Argus.

## W-5 Vulnerability detection  (6 pts)  — **Argus starts AHEAD**

### W-5.1 Inventory → CVE correlation  (3 pts) ⬜
*Wazuh:* correlates agent package inventory with CVE feeds.
- [ ] Map W-1.5 package inventory to CPE/product-version
- [ ] Correlate against the existing NVD/OSV KB → per-host vuln list
- [ ] Vulnerability records (host, package, CVE, fixed-version, state)
### W-5.2 CVE feeds  (0 pts) ➖
Argus already ingests NVD/EPSS/KEV/OSV continuously. (Adjacent.)
### W-5.3 Prioritization (**better than Wazuh**)  (3 pts) ⬜
- [ ] EPSS + KEV + Argus scoring on each host vuln
- [ ] Prioritized per-host remediation view
- [ ] "Known-exploited on your fleet" surfacing
*Parity when:* each agent shows a prioritized, deduped vuln list; KEV/EPSS ranking exceeds plain CVE match.

## W-6 Security Configuration Assessment  (7 pts)

### W-6.1 SCA engine  (4 pts) ⬜
*Wazuh:* agent runs policy checks (command/file/registry conditions) → pass/fail with remediation text.
- [ ] Policy file format (checks, conditions, remediation, compliance refs)
- [ ] Agent-side check runner (file/command/registry/process conditions)
- [ ] Result scoring + pass/fail/NA
- [ ] SCA events → pipeline + store
### W-6.2 CIS benchmark content  (3 pts) ⬜
- [ ] CIS Linux policies (Ubuntu/RHEL)
- [ ] CIS Windows policies
- [ ] Policy versioning + author/import path
*Parity when:* an agent runs a CIS benchmark and reports scored pass/fail with remediation.

## W-7 Regulatory compliance  (6 pts)  — reporting, guardrail-safe
*Wazuh:* maps alerts/checks to frameworks and renders per-framework dashboards/reports.
- [ ] W-7.1 PCI DSS mapping + report
- [ ] W-7.2 HIPAA mapping + report
- [ ] W-7.3 GDPR mapping + report
- [ ] W-7.4 NIST 800-53 mapping + report
- [ ] W-7.5 TSC mapping + report
- [ ] W-7.6 GPG13 mapping + report
*Parity when:* each framework has a populated view/report driven by rule+SCA compliance tags.

## W-8 MITRE ATT&CK  (0 pts) ➖
Argus already maps ATT&CK + has a navigator. Wire rule/event ATT&CK tags into it. (Adjacent.)

## W-9 Active response & IR  (8 pts)  — gated for real endpoints

- [ ] W-9.1 Response orchestrator (server decides + dispatches to agent) (3 pts) ⬜
- [ ] W-9.2 Built-in responses: firewall-drop, disable-account, restart-service, host-isolate (2 pts) ⬜
- [ ] W-9.3 Remote command execution / live agent queries for IR (2 pts) ⬜
- [ ] W-9.4 Stateful + timed rollback, full audit trail (1 pt) ⬜
*Parity when:* a rule can trigger a response on an agent, with rollback and audit (guardrail decision required).

## W-10 Integrations (integrator)  (4 pts)
- [ ] W-10.1 VirusTotal enrichment on hashes/IPs (1 pt) ⬜
- [ ] W-10.3 SOAR/webhook/Slack/PagerDuty outbound (1 pt) ⬜ *(W-10.2 webhooks/SIEM sinks already exist ➖; W-10.4 CDB-style lists from Argus TI ➖)*
- [ ] W-10.5 Custom-integration SDK + config (2 pts) ⬜
*Parity when:* alerts fan out to external tools and enrichment integrations run on events.

## W-11 Cloud security (wodles)  (11 pts)  — guardrail-safe, API-only
- [ ] W-11.1 AWS: CloudTrail, GuardDuty, VPC Flow, Config, Macie, Inspector, WAF, S3 pulls (3 pts) ⬜
- [ ] W-11.2 Azure: Log Analytics, Storage, Graph (2 pts) ⬜
- [ ] W-11.3 GCP: Pub/Sub, Storage (2 pts) ⬜
- [ ] W-11.4 Office 365 audit (1 pt) ⬜
- [ ] W-11.5 GitHub audit (1 pt) ⬜
- [ ] W-11.6 Cloud posture/config rules + findings (2 pts) ⬜
*Parity when:* each cloud source ingests into the same decode→rules→alert pipeline.

## W-12 Container security  (4 pts)
- [ ] W-12.1 Docker listener (images/volumes/network/running; privileged + shell-in-container alerts) (2 pts) ⬜
- [ ] W-12.2 Kubernetes audit + runtime events (2 pts) ⬜
*Parity when:* Docker/K8s events raise alerts in the pipeline.

## W-13 Scale & operations  (10 pts)
- [ ] W-13.1 Manager clustering (master/worker, HA) (3 pts) ⬜
- [ ] W-13.2 Agent groups + centralized config push (2 pts) ⬜
- [ ] W-13.3 Index lifecycle/retention (ISM) (1 pt) ⬜
- [ ] W-13.4 Deployment: Docker, K8s, Ansible/Puppet, OS packages (2 pts) ⬜
- [ ] W-13.5 Agentless (SSH) + network-device syslog ingest (2 pts) ⬜
*Parity when:* a clustered deployment manages grouped agents with retention and agentless sources.

## W-14 Dashboard modules  (9 pts)
- [ ] W-14.1 Security events module (2 pts) ⬜
- [ ] W-14.2 Integrity monitoring (FIM) module (1 pt) ⬜
- [ ] W-14.3 Vulnerabilities module (1 pt) ⬜
- [ ] W-14.4 SCA module (1 pt) ⬜
- [ ] W-14.5 Regulatory compliance views (1 pt) ⬜
- [ ] W-14.7 Threat hunting / query dev-tools (1 pt) ⬜
- [ ] W-14.8 Cloud / Docker / agent-management views (2 pts) ⬜ *(W-14.6 MITRE dashboard already exists ➖)*
*Parity when:* every Wazuh dashboard module has an Argus equivalent.

## W-15 Content & long-tail  (10 pts)
- [ ] W-15.1 Broad out-of-box ruleset across products (4 pts) ⬜
- [ ] W-15.2 Broad decoder library (3 pts) ⬜
- [ ] W-15.3 Osquery integration (1 pt) ⬜
- [ ] W-15.4 CIS-CAT integration (1 pt) ⬜
- [ ] W-15.5 Syscheck/rootcheck policy content packs (1 pt) ⬜
*Parity when:* out-of-box detection/decoder/policy breadth approaches Wazuh's default coverage.

---

# PART 3 — Phase sequence

| Phase | Theme | Capabilities | Pts | Guardrail |
|---|---|---|---:|---|
| **A** | Spine | W-1.1–1.3, W-2.1–2.4, W-3.1, W-4.1 | 61 | lab VMs OK; real endpoints later |
| **B** | Host telemetry | W-1.4–1.6, W-4.2, W-14.1–14.2 | 28 | lab VMs OK |
| **C** | Vulnerability mgmt | W-5.1, W-5.3, W-14.3 | 7 | **guardrail-safe** |
| **D** | Posture & compliance | W-6.1–6.2, W-7.1–7.6, W-14.4–14.5 | 15 | mostly safe |
| **E** | Response & integrations | W-1.7, W-9.1–9.4, W-10.x | 16 | active response = gate |
| **F** | Cloud & container | W-11.1–11.6, W-12.1–12.2, W-14.8 | 17 | **guardrail-safe** |
| **G** | Scale & ops | W-13.1–13.5, W-1.8 | 13 | — |
| **H** | Content & long-tail | W-15.1–15.5 | 10 | — |
| **R** | Rootcheck + hunting + polish | W-1.6, W-14.7 | 6 | — |

Recommended checkpoint **"v1 endpoint parity" = Phases A–D** (111 pts, 37% of 300). Everything else after.

---

# PART 4 — Architecture decisions (defaults to confirm)
1. **Event store:** OpenSearch for host events/alerts + keep Postgres for TI/assets/config. *(rec: yes)*
2. **Rule/decoder format:** Wazuh-compatible (inherit community content; Argus already emits Wazuh rules). *(rec: yes)*
3. **Agent:** Go single binary extending the AED agent/gateway seed. *(rec: yes)*
4. **Guardrails:** lab-VM development is allowed under current AED rules; the later gate is **real/company
   endpoints + active response** (W-1.7, W-9). *(decision deferred to when the spine works)*
5. **v1 scope:** Phases A–D. *(rec: yes)*
6. **Licensing:** Wazuh content is GPLv2/AGPLv3 — decide reuse-vs-author and the effect on Argus's license.

---

# PART 5 — Scorecard summary

| Capability group | Build pts | Built | % |
|---|---:|---:|---:|
| W-1 Endpoint agent | 56 | 0 | 0% |
| W-2 Server/manager | 40 | 0 | 0% |
| W-3 Indexer | 8 | 0 | 0% |
| W-4 Dashboard shell | 5 | 0 | 0% |
| W-5 Vulnerability mgmt | 6 | 0 | 0% |
| W-6 SCA | 7 | 0 | 0% |
| W-7 Compliance | 6 | 0 | 0% |
| W-9 Active response | 8 | 0 | 0% |
| W-10 Integrations | 4 | 0 | 0% |
| W-11 Cloud | 11 | 0 | 0% |
| W-12 Container | 4 | 0 | 0% |
| W-13 Scale/ops | 10 | 0 | 0% |
| W-14 Dashboard modules | 9 | 0 | 0% |
| W-15 Content | 10 | 0 | 0% |
| **TOTAL (Wazuh parity)** | **300** | **0** | **0%** |
| Adjacent (already in Argus, not counted) | W-2.5, W-5.2, W-8, W-10.2/10.4, W-14.6 | — | ➖ |

Update the checkboxes in Part 2 as tasks are built+verified; recompute each group and the total each review.

---

# PART 6 — Open decisions + honest notes

**Open decisions for the builder:** the six in Part 4.

**Honest notes:**
- Full parity (300 pts) is a **year-plus** program even with heavy AI compression. The agent→rules→store→alerts
  spine (Phase A, 61 pts) is the first real milestone.
- Argus is **pre-product, zero users**. "Build to match a reference" runs ahead of the project's discovery
  discipline (validate a real need first) — a deliberate builder call, recorded.
- The genuine "better than Wazuh" is **both-sides visibility** (Argus keeps external surface + TI that Wazuh
  lacks) plus **EPSS/KEV vuln prioritization**. Copying Wazuh matches it; those two exceed it.

**Next step:** builder reviews this plan + the Part 4 decisions. **No build starts until then.**
