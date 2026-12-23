---
trigger: glob
globs:
  - "threatlens/src/threatlens/detect/**"
  - "threatlens/config/*.yaml"
  - "threatlens/tests/test_detect*.py"
description: Rules for Sigma/pySigma, Suricata, YARA, and Wazuh detection engineering and validation in Argus.
---

# Detection Engineering (Sigma / pySigma / Suricata / YARA / Wazuh)

## Existing Layout
- Generators & validators: `threatlens/src/threatlens/detect/rules.py` (`pySigma >=1.5.1` with Splunk/Kusto/Elasticsearch backends, `suricataparser`, `yara-python`, native Wazuh XML check).
- Hunt library & retro hunts: `threatlens/src/threatlens/detect/hunts.py`, `hunts.yml`, `retro.py`, `attack.py`.
- Scoring & profile configs: `threatlens/config/scoring.yaml`, `pirs.yaml`, `org_profile.yaml`.

## Mandatory Standards
1. **Valid Sigma YAML + `pySigma`:** Every Sigma rule must parse and convert cleanly through `pySigma` into all configured backends (Splunk SPL, Sentinel/Defender KQL, Elastic Lucene) with zero runtime network downloads (validators downloading ATT&CK/D3FEND at runtime stay disabled per ADR 0020).
2. **Required Metadata:** Include `title`, deterministic `id` (UUID), `status`, `author`, `date`, `references`, `level`, `tags` with valid MITRE ATT&CK tactic/technique IDs (`attack.tXXXX[.YYY]`), `tlp` marking, and `falsepositives` notes.
3. **Engine Validation:**
   - Suricata rules (`SID_BASE = 9_100_000`) must pass `suricataparser` and CI's real `suricata -T` check.
   - YARA rules must pass `yara.compile` (no unbounded regexes or slow wildcards).
   - Wazuh XML rules must pass strict XML parse with Argus CDB list references.
4. **Chunking & Safe Values:** Keep IOC lists chunked (`CHUNK = 500`) and escape/sanitize all indicator values before interpolating into queries or rule syntax.
5. **Positive & Negative Fixture Tests:** Every new or modified detection rule requires at least one matching (true-positive) and one benign/allowlisted (false-positive) fixture test, plus TLP-clearance filtering verification.
6. **Alert Deduplication & Revocation:** When IOCs expire or move to allowlist, ensure generated exports/rules revoke them cleanly on the next cycle.
