"""Positive & negative detection fixture corpus for Sigma, Suricata, YARA, and Wazuh
(SPEC.md Phase 3.1-3.2), plus Phase 2.2 alert retry and Phase 3.4 provenance/suppression."""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime, timedelta
from typing import Any
from xml.etree import ElementTree as ET

import pytest
import yara
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from tests.test_cases import App
from tests.test_cases import app as app  # fixture re-export
from tests.test_enrich import http, seeded, upstream  # noqa: F401  # fixtures
from threatlens.detect import rules as gen
from threatlens.models import AlertEvent, AlertRule, AuditLog, Indicator, Integration, Observable
from threatlens.settings import Settings
from threatlens.share import alerts, sinks

SM = async_sessionmaker[AsyncSession]

MALICIOUS_PAYLOAD = b"argus-test-malware-fixture-binary-payload-v1"
BENIGN_PAYLOAD = b"argus-test-benign-document-payload-v1"
MAL_MD5 = hashlib.md5(MALICIOUS_PAYLOAD, usedforsecurity=False).hexdigest()
MAL_SHA1 = hashlib.sha1(MALICIOUS_PAYLOAD, usedforsecurity=False).hexdigest()
MAL_SHA256 = hashlib.sha256(MALICIOUS_PAYLOAD).hexdigest()
BENIGN_IP = "192.0.2.250"
BENIGN_DOMAIN = "benign.internal.example"

CORPUS_IOCS: tuple[gen.Ioc, ...] = (
    gen.Ioc(1, "ipv4-addr", "203.0.113.77", 92, "TLP:GREEN", ("c2",), ("feodo",)),
    gen.Ioc(2, "ipv4-net", "198.51.100.0/24", 84, "TLP:CLEAR", ("botnet",), ("spamhaus",)),
    gen.Ioc(3, "domain-name", "evil-c2.example.org", 88, "TLP:GREEN", ("phish",), ("openphish",)),
    gen.Ioc(4, "url", "https://drop.example.org/stage2.bin", 90, "TLP:AMBER", ("malware",), ("urlhaus",)),
    gen.Ioc(5, "file-md5", MAL_MD5, 95, "TLP:GREEN", ("malware",), ("malwarebazaar",)),
    gen.Ioc(6, "file-sha1", MAL_SHA1, 95, "TLP:GREEN", ("malware",), ("malwarebazaar",)),
    gen.Ioc(7, "file-sha256", MAL_SHA256, 98, "TLP:GREEN", ("malware",), ("malwarebazaar",)),
)


def test_sigma_fixture_corpus_positive_and_negative_all_families() -> None:
    built = gen.sigma_rules(CORPUS_IOCS, author="Argus CI", base_url="https://argus.example")
    families_seen = {r.name.split("_")[1] for r in built}
    assert {"ip", "net", "domain", "url", "md5", "sha1", "sha256"} <= families_seen

    expected_positive = {
        "ip": "203.0.113.77",
        "net": "198.51.100.0/24",
        "domain": "evil-c2.example.org",
        "url": "https://drop.example.org/stage2.bin",
        "md5": MAL_MD5.upper(),
        "sha1": MAL_SHA1.upper(),
        "sha256": MAL_SHA256.upper(),
    }
    for r in built:
        fam = r.name.split("_")[1]
        assert r.problems == [], (r.name, r.problems)
        assert expected_positive[fam] in r.body
        assert BENIGN_IP not in r.body
        assert BENIGN_DOMAIN not in r.body
        for backend in gen.SIGMA_BACKENDS:
            q = r.queries.get(backend, "")
            assert q.strip(), f"{r.name} missing {backend} query"
            assert BENIGN_IP not in q
            assert BENIGN_DOMAIN not in q
            assert "attack." in " ".join(r.tags)


def test_suricata_fixture_corpus_positive_and_negative() -> None:
    built = gen.suricata_rules(CORPUS_IOCS, author="Argus CI")
    all_body = "\n".join(r.body for r in built)
    assert "203.0.113.77" in all_body
    assert "198.51.100.0/24" in all_body
    assert "evil-c2.example.org" in all_body
    assert "drop.example.org" in all_body
    assert "/stage2.bin" in all_body
    assert BENIGN_IP not in all_body
    assert BENIGN_DOMAIN not in all_body
    for r in built:
        gen.check_suricata(r.body)
        assert r.tags
        assert r.tags[0].startswith("attack.t")


def test_yara_fixture_corpus_matches_only_malicious_bytes() -> None:
    built = gen.yara_rules(CORPUS_IOCS, author="Argus CI")
    assert {r.name for r in built} == {
        "argus_md5_file.yar",
        "argus_sha1_file.yar",
        "argus_sha256_file.yar",
    }
    for r in built:
        compiled = yara.compile(source=r.body)
        assert compiled.match(data=MALICIOUS_PAYLOAD), f"{r.name} missed malicious fixture"
        assert not compiled.match(data=BENIGN_PAYLOAD), f"{r.name} false-positived on benign fixture"


def test_wazuh_fixture_corpus_structure_and_mitre() -> None:
    rule = gen.wazuh_rules("Argus CI")
    gen.check_wazuh(rule.body)
    root = ET.fromstring(rule.body)  # noqa: S314
    rules = list(root.iter("rule"))
    assert len(rules) == 4
    lists = {r.findtext("list") for r in rules}
    assert lists == {"etc/lists/argus-ip", "etc/lists/argus-domain", "etc/lists/argus-url"}
    for r in rules:
        assert r.findtext("mitre/id", "").startswith("T")


async def test_alert_retry_recovers_and_stops_at_max(sm: SM, monkeypatch: pytest.MonkeyPatch) -> None:
    now = datetime.now(UTC)
    async with sm() as s, s.begin():
        ch = Integration(
            name="ops-webhook",
            kind="webhook",
            enabled=True,
            config={"url": "https://hooks.example.org/alerts"},
            max_tlp="TLP:GREEN",
            interval_minutes=60,
            created_by="test",
        )
        s.add(ch)
        await s.flush()
        rule = AlertRule(
            name="retry-test",
            kind="score",
            enabled=True,
            params={"min_score": 80},
            channels=[ch.id],
            max_tlp="TLP:GREEN",
            cursor={"since": (now - timedelta(minutes=5)).isoformat()},
            created_by="test",
            created_at=now,
            updated_at=now,
        )
        s.add(rule)
        await s.flush()
        ev_recover = AlertEvent(
            rule_id=rule.id,
            dedup_key="k-recover",
            title="Transient failure alert",
            body={"lines": ["line 1"], "link": "/events"},
            tlp="TLP:GREEN",
            created_at=now,
            delivered={str(ch.id): "failed (1/3): 503 upstream"},
        )
        ev_exhaust = AlertEvent(
            rule_id=rule.id,
            dedup_key="k-exhaust",
            title="Exhausted alert",
            body={"lines": ["line 2"], "link": "/events"},
            tlp="TLP:GREEN",
            created_at=now,
            delivered={str(ch.id): "failed (3/3): 500 permanent"},
        )
        s.add_all([ev_recover, ev_exhaust])
        await s.flush()
        ch_id, recover_id, exhaust_id = ch.id, ev_recover.id, ev_exhaust.id

    calls: list[str] = []

    async def fake_send(*_args: Any, **kwargs: Any) -> None:
        alert = _args[4]
        calls.append(alert.title)

    monkeypatch.setattr(sinks, "send_alert", fake_send)
    sent, held = await alerts.retry_failed(sm, Settings(env="test"))
    assert (sent, held) == (1, 0)
    assert calls == ["Transient failure alert"]

    async with sm() as s:
        r_ok = await s.get(AlertEvent, recover_id)
        r_ex = await s.get(AlertEvent, exhaust_id)
        assert r_ok is not None
        assert r_ok.delivered[str(ch_id)] == "sent"
        assert r_ex is not None
        assert r_ex.delivered[str(ch_id)].startswith("failed (3/3):")


async def test_detection_stats_and_suppression_audit(app: App) -> None:
    http_c = app.c
    sm = app.sm
    hdr = app.h("analyst")
    async with sm() as s, s.begin():
        obs1 = Observable(
            type="domain-name",
            value="tp-bad.example.com",
            canonical_key="domain-name:tp-bad.example.com",
            defanged="tp-bad[.]example[.]com",
            sightings_count=1,
        )
        obs2 = Observable(
            type="domain-name",
            value="fp-good.example.com",
            canonical_key="domain-name:fp-good.example.com",
            defanged="fp-good[.]example[.]com",
            sightings_count=1,
        )
        s.add_all([obs1, obs2])
        await s.flush()
        s.add_all(
            [
                Indicator(
                    observable_id=obs1.id,
                    stix_id="indicator--11111111-1111-4111-8111-000000000001",
                    pattern="[domain-name:value = 'tp-bad.example.com']",
                    tlp="TLP:GREEN",
                    status="active",
                    priority_score=80.0,
                    analyst_verdict="tp",
                ),
                Indicator(
                    observable_id=obs2.id,
                    stix_id="indicator--11111111-1111-4111-8111-000000000002",
                    pattern="[domain-name:value = 'fp-good.example.com']",
                    tlp="TLP:GREEN",
                    status="false_positive",
                    priority_score=10.0,
                    analyst_verdict="fp",
                ),
            ]
        )

    add_r = await http_c.post(
        "/api/v1/detections/suppress",
        json={"kind": "domain", "value": "fp-good.example.com", "reason": "Confirmed internal scanner"},
        headers=hdr,
    )
    assert add_r.status_code == 201
    sid = add_r.json()["id"]

    dup_r = await http_c.post(
        "/api/v1/detections/suppress",
        json={"kind": "domain", "value": "fp-good.example.com", "reason": "duplicate"},
        headers=hdr,
    )
    assert dup_r.status_code == 409

    st_r = await http_c.get("/api/v1/detections/stats", headers=hdr)
    assert st_r.status_code == 200
    st = st_r.json()
    assert st["verdicts"]["truePositive"] == 1
    assert st["verdicts"]["falsePositive"] == 1
    assert st["verdicts"]["falsePositiveRate"] == 0.5
    assert st["suppressions"] == 1

    ls_r = await http_c.get("/api/v1/detections/suppressions", headers=hdr)
    assert ls_r.status_code == 200
    assert [x["id"] for x in ls_r.json()] == [sid]

    del_r = await http_c.delete(f"/api/v1/detections/suppress/{sid}", headers=hdr)
    assert del_r.status_code == 204

    async with sm() as s:
        actions = list((await s.scalars(select(AuditLog.action))).all())
        assert "detections.suppress" in actions
        assert "detections.unsuppress" in actions
