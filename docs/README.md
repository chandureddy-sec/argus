# Argus Documentation Index

## Active Engineering & Migration
- [Audit & Gap Report](AUDIT_AND_GAP_REPORT.md) — Keep / Fix / Refactor / Missing matrix and configuration checklist
- [Phased Migration Spec](architecture/SPEC.md) — Roadmap from current state (Phase 0 → Phase 5)
- [Constraints & Quality Gates](architecture/CONSTRAINTS.md) — Security, latency, coverage, and laptop RAM budgets
- [SOC UI Design System](architecture/DESIGN.md) — Current `Matte Rich` tokens vs target `#080B09` / `#22C55E` command center

## Component Guides
- [ReconX Engine & CLI](RECONX.md) — Go recon engine usage and build guide
- [ThreatLens Backend](../threatlens/README.md) — API, worker, scoring, CLI, and config
- [ThreatLens ADRs](../threatlens/docs/adr/) — Architecture decision records (`0001`–`0022`)
- [ThreatLens Threat Model](../threatlens/docs/THREAT_MODEL.md) · [Data Model](../threatlens/docs/DATA_MODEL.md) · [Sources](../threatlens/docs/SOURCES.md)
- [Web UI](../web/README.md) — React 18 / TypeScript / Tailwind app

## Audits, Planning & Research
- [Technical Audit (2026-11-18)](audits/ARGUS_TECHNICAL_AUDIT.md) — Prior read-only audit snapshot (`feat/ws11-10-observability`)
- [Wazuh Full Parity Plan](planning/wazuh-parity-plan.md) — Inside-out SIEM/XDR parity spec (`0/300` points built)
- [DNS Intelligence Research](research/dns/ARGUS_DNS_Intelligence_Complete_Research.md) — DNS telemetry & DoH research notes
