"""RFC 5424 and RFC 3164 Syslog parser normalizing lines into OCSF event dicts."""

from __future__ import annotations

import ipaddress
import re
from datetime import UTC, datetime
from typing import Any

# RFC 5424: <PRI>VERSION TIMESTAMP HOSTNAME APP-NAME PROCID MSGID STRUCTURED-DATA MSG
_RFC5424 = re.compile(
    r"^<(?P<pri>\d{1,3})>1\s+"
    r"(?P<ts>\S+)\s+"
    r"(?P<host>\S+)\s+"
    r"(?P<app>\S+)\s+"
    r"(?P<proc>\S+)\s+"
    r"(?P<msgid>\S+)\s+"
    r"(?P<sd>-|\[.*?\])\s*"
    r"(?P<msg>.*)$"
)

# RFC 3164: <PRI>Mmm dd HH:MM:SS HOST TAG: MSG
_RFC3164 = re.compile(
    r"^<(?P<pri>\d{1,3})>"
    r"(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+"
    r"(?P<tag>[^:\s]+):\s*"
    r"(?P<msg>.*)$"
)

_IP_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")
_SRC_RE = re.compile(r"\b(?:from|src|source|rhost)[=:\s]+(\d{1,3}(?:\.\d{1,3}){3})\b", re.IGNORECASE)
_DST_RE = re.compile(r"\b(?:to|dst|dest|destination)[=:\s]+(\d{1,3}(?:\.\d{1,3}){3})\b", re.IGNORECASE)
_USER_RE = re.compile(r"\b(?:for (?:invalid user )?|user[=:\s]+)([a-z0-9._-]{1,64})\b", re.IGNORECASE)

# Syslog severity (0=emerg .. 7=debug) -> OCSF severity_id (6=fatal .. 1=info)
_SEV_MAP = {0: 6, 1: 5, 2: 5, 3: 4, 4: 3, 5: 2, 6: 1, 7: 1}


def _valid_ip(cand: str) -> str | None:
    try:
        return str(ipaddress.ip_address(cand))
    except ValueError:
        return None


def _classify(app: str, msg: str) -> tuple[int, int]:
    low = f"{app} {msg}".lower()
    if any(k in low for k in ("sshd", "sudo", "pam_unix", "login", "auth", "failed password")):
        return 3002, 3  # Authentication
    if any(k in low for k in ("suricata", "snort", "zeek", "alert", "ids", "edr")):
        return 2004, 2  # Detection Finding
    if any(k in low for k in ("firewall", "iptables", "nftables", "ufw", "netfilter", "src=")):
        return 4001, 4  # Network Activity
    return 2001, 2  # Security Finding


def _extract_entities(msg: str) -> dict[str, str]:
    out: dict[str, str] = {}
    if (m := _SRC_RE.search(msg)) and (ip := _valid_ip(m.group(1))):
        out["src_ip"] = ip
    if (m := _DST_RE.search(msg)) and (ip := _valid_ip(m.group(1))):
        out["dst_ip"] = ip
    if "src_ip" not in out:
        for cand in _IP_RE.findall(msg):
            if ip := _valid_ip(cand):
                out["src_ip"] = ip
                break
    if m := _USER_RE.search(msg):
        out["user"] = m.group(1)
    return out


def parse_syslog_line(
    line: str,
    *,
    default_source: str = "syslog",
    tlp: str = "TLP:GREEN",
    now: datetime | None = None,
) -> dict[str, Any]:
    """Parse one RFC 5424 or RFC 3164 line into an OCSF-ready dict.

    Unparseable lines return a deliberately invalid dict so ``ingest_batch``
    records them cleanly in ``ingest_dlq`` with their original raw text.
    """
    raw = line.strip()
    ref_now = (now or datetime.now(UTC)).astimezone(UTC)

    m5424 = _RFC5424.match(raw)
    if m5424:
        pri = int(m5424.group("pri"))
        sev = _SEV_MAP.get(pri & 0x07, 1)
        host = m5424.group("host")
        app = m5424.group("app")
        msg = m5424.group("msg")
        ts = m5424.group("ts")
        if ts == "-":
            ts = ref_now.isoformat()
        class_uid, category_uid = _classify(app, msg)
        payload = {"hostname": host, "app": app, "facility": pri >> 3, **_extract_entities(msg)}
        return {
            "class_uid": class_uid,
            "category_uid": category_uid,
            "severity_id": sev,
            "event_ts": ts,
            "source": default_source,
            "tlp": tlp,
            "message": msg[:2048],
            "payload": payload,
        }

    m3164 = _RFC3164.match(raw)
    if m3164:
        pri = int(m3164.group("pri"))
        sev = _SEV_MAP.get(pri & 0x07, 1)
        host = m3164.group("host")
        tag = m3164.group("tag")
        app = tag.split("[", 1)[0]
        msg = m3164.group("msg")
        ts_str = " ".join(m3164.group("ts").split())
        try:
            dt = datetime.strptime(f"{ref_now.year} {ts_str}", "%Y %b %d %H:%M:%S").replace(tzinfo=UTC)
            ts = dt.isoformat()
        except ValueError:
            ts = ""
        class_uid, category_uid = _classify(app, msg)
        payload = {"hostname": host, "app": app, "facility": pri >> 3, **_extract_entities(msg)}
        return {
            "class_uid": class_uid,
            "category_uid": category_uid,
            "severity_id": sev,
            "event_ts": ts,
            "source": default_source,
            "tlp": tlp,
            "message": msg[:2048],
            "payload": payload,
        }

    # Unrecognized format -> intentionally fails OCSF validation and lands in ingest_dlq.
    return {"raw_syslog": raw[:4096], "parse_error": "unrecognized syslog format"}
