"""SAST report interoperability helpers: SARIF 2.1.0 export and baseline diffing."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
_SEV_TO_LEVEL = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
    "INFO": "note",
}
_SEV_TO_SCORE = {
    "CRITICAL": "9.5",
    "HIGH": "8.0",
    "MEDIUM": "5.5",
    "LOW": "2.5",
    "INFO": "0.0",
}


def _help_uri(finding: Mapping[str, Any]) -> str | None:
    cve = str(finding.get("cve") or "").upper()
    if cve.startswith("CVE-"):
        return f"https://nvd.nist.gov/vuln/detail/{cve}"
    cwe = str(finding.get("cwe") or "").upper()
    if cwe.startswith("CWE-") and cwe[4:].isdigit():
        return f"https://cwe.mitre.org/data/definitions/{cwe[4:]}.html"
    return None


def _rule_id(finding: Mapping[str, Any]) -> str:
    rules = finding.get("rules")
    if isinstance(rules, list) and rules and str(rules[0]).strip():
        return str(rules[0]).strip()[:200]
    cve = str(finding.get("cve") or "").strip()
    if cve:
        return cve
    cwe = str(finding.get("cwe") or "").strip()
    if cwe:
        return cwe
    return f"argus.{str(finding.get('category') or 'finding').lower()}"


def to_sarif(report: Mapping[str, Any], *, tool_version: str = "0.1.0") -> dict[str, Any]:
    """Convert a unified Argus SAST report into a SARIF 2.1.0 document."""
    findings = report.get("findings") or []
    rules_by_id: dict[str, dict[str, Any]] = {}
    rule_index: dict[str, int] = {}
    results: list[dict[str, Any]] = []

    for f in findings:
        if not isinstance(f, Mapping):
            continue
        rid = _rule_id(f)
        sev = str(f.get("severity") or "INFO").upper()
        level = _SEV_TO_LEVEL.get(sev, "note")
        title = str(f.get("title") or rid)[:240]
        msg = str(f.get("message") or title)[:1000]
        cwe = str(f.get("cwe") or "").upper()
        cve = str(f.get("cve") or "").upper()
        scanners = [str(s) for s in (f.get("detectedBy") or []) if s]

        if rid not in rules_by_id:
            tags = ["security", *scanners]
            if cwe:
                tags.append(cwe)
            if cve:
                tags.append(cve)
            rule_obj: dict[str, Any] = {
                "id": rid,
                "name": rid,
                "shortDescription": {"text": title},
                "fullDescription": {"text": msg},
                "defaultConfiguration": {"level": level},
                "properties": {
                    "security-severity": _SEV_TO_SCORE.get(sev, "0.0"),
                    "tags": list(dict.fromkeys(tags)),
                },
            }
            if uri := _help_uri(f):
                rule_obj["helpUri"] = uri
            rule_index[rid] = len(rules_by_id)
            rules_by_id[rid] = rule_obj

        res: dict[str, Any] = {
            "ruleId": rid,
            "ruleIndex": rule_index[rid],
            "level": level,
            "message": {"text": msg},
            "partialFingerprints": {"primaryLocationLineHash": str(f.get("id") or "")},
            "properties": {
                "severity": sev,
                "detectedBy": scanners,
                "mergedCount": int(f.get("mergedCount") or 1),
                **({"cwe": cwe} if cwe else {}),
                **({"cve": cve} if cve else {}),
                **({"package": str(f["package"])} if f.get("package") else {}),
                **({"fixedVersion": str(f["fixedVersion"])} if f.get("fixedVersion") else {}),
            },
        }
        file_path = str(f.get("file") or "").strip().lstrip("/")
        if file_path:
            phys: dict[str, Any] = {"artifactLocation": {"uri": file_path}}
            line = f.get("line")
            if isinstance(line, int) and line > 0:
                phys["region"] = {"startLine": line}
            res["locations"] = [{"physicalLocation": phys}]
        results.append(res)

    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Argus Unified SAST",
                        "version": tool_version,
                        "informationUri": "https://github.com/chandureddy-sec/argus",
                        "rules": list(rules_by_id.values()),
                    }
                },
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "properties": {
                            "source": str(report.get("source") or ""),
                            "scanners": list(report.get("selectedScanners") or []),
                        },
                    }
                ],
                "results": results,
            }
        ],
    }


def diff_findings(
    current: Sequence[Mapping[str, Any]],
    baseline: Sequence[Mapping[str, Any]],
) -> dict[str, Any]:
    """Compare unified findings against a baseline using each finding's stable ``id``."""
    cur_map = {str(f.get("id") or ""): dict(f) for f in current if f.get("id")}
    base_map = {str(f.get("id") or ""): dict(f) for f in baseline if f.get("id")}

    new_ids = [fid for fid in cur_map if fid not in base_map]
    resolved_ids = [fid for fid in base_map if fid not in cur_map]
    unchanged_count = sum(1 for fid in cur_map if fid in base_map)

    new_items = [cur_map[fid] for fid in new_ids]
    resolved_items = [base_map[fid] for fid in resolved_ids]
    new_by_sev = dict.fromkeys(("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"), 0)
    for item in new_items:
        sev = str(item.get("severity") or "INFO").upper()
        new_by_sev[sev] = new_by_sev.get(sev, 0) + 1

    return {
        "newCount": len(new_items),
        "resolvedCount": len(resolved_items),
        "unchangedCount": unchanged_count,
        "newBySeverity": new_by_sev,
        "new": new_items,
        "resolved": resolved_items,
    }
