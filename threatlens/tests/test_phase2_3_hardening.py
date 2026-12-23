"""Phase 2.2-2.3 & Phase 3 tests: IOC revocation exports, alert retry hygiene,
Sigma backend conversion fixtures, and sliding-window OCSF correlation."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any

import pytest
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from threatlens.detect import rules as gen
from threatlens.detect.correlate import CorrelationRule, evaluate_store, evaluate_window
from threatlens.models import OcsfEvent
from threatlens.share import select as sel
from threatlens.share import stix

SM = async_sessionmaker[AsyncSession]


def _make_row(status: str, score: float = 0.0) -> Any:
    now = datetime(2026, 12, 23, 12, 0, tzinfo=UTC)
    ind = SimpleNamespace(
        id=1,
        stix_id="indicator--00000000-0000-4000-8000-000000000001",
        pattern="[ipv4-addr:value = '198.51.100.9']",
        created_at=now,
        updated_at=now,
        valid_from=now,
        valid_until=None,
        priority_score=score,
        tlp="TLP:CLEAR",
        labels=["c2"],
        status=status,
    )
    obs = SimpleNamespace(type="ipv4-addr", defanged="198[.]51[.]100[.]9", value="198.51.100.9")
    return sel.Row(ind=ind, obs=obs, sources=[])  # type: ignore[arg-type]


@pytest.mark.parametrize("status", ["false_positive", "expired", "revoked"])
def test_stix_revokes_non_active_statuses(status: str) -> None:
    obj = stix.indicator(_make_row(status), "identity--00000000-0000-4000-8000-000000000002")
    assert obj["revoked"] is True
    assert obj["description"].startswith("Withdrawn:")


def test_select_where_includes_revocations_when_enabled() -> None:
    conds_on = " ".join(str(c) for c in sel.where(sel.Rules(revocations=True)))
    conds_off = " ".join(str(c) for c in sel.where(sel.Rules(revocations=False)))
    assert "status IN" in conds_on
    assert "status IN" not in conds_off


def test_sigma_escaping_and_all_backends_compile() -> None:
    iocs = [
        gen.Ioc(1, "ipv4-addr", "203.0.113.99", 88, "TLP:GREEN", ("c2",), ("feodo",)),
        gen.Ioc(2, "domain-name", "bad-host.example", 82, "TLP:CLEAR", ("phishing",), ("openphish",)),
    ]
    built = gen.sigma_rules(iocs, author="Argus CI", base_url="https://argus.example")
    assert built
    for r in built:
        assert r.problems == []
        for backend in gen.SIGMA_BACKENDS:
            assert backend in r.queries
            assert r.queries[backend].strip()
        # Negative sanity: benign unrelated values never appear in generated queries.
        assert "192.0.2.250" not in r.body


def _evt(uid: str, ts: datetime, ip: str, *, sev: int = 3, tlp: str = "TLP:GREEN") -> Any:
    return SimpleNamespace(
        event_uid=uid,
        class_uid=3002,
        severity_id=sev,
        event_ts=ts,
        source="ssh",
        tlp=tlp,
        payload={"src_ip": ip, "user": "root"},
    )


def test_correlation_window_threshold_dedup_and_tlp() -> None:
    t0 = datetime(2026, 12, 23, 12, 0, tzinfo=UTC)
    rule = CorrelationRule(
        id="brute_force_ssh",
        title="Repeated SSH authentication failures",
        tactic="credential-access",
        technique="T1110",
        window_seconds=300,
        threshold=3,
        group_by="src_ip",
        class_uid=3002,
        severity_min=2,
    )
    events = [
        _evt("e1", t0, "198.51.100.1", tlp="TLP:GREEN"),
        _evt("e2", t0 + timedelta(seconds=60), "198.51.100.1", tlp="TLP:AMBER"),
        _evt("e3", t0 + timedelta(seconds=120), "198.51.100.1", tlp="TLP:GREEN"),
        # Negative: only 2 hits within window for 203.0.113.5
        _evt("e4", t0, "203.0.113.5"),
        _evt("e5", t0 + timedelta(seconds=30), "203.0.113.5"),
        # Negative: 3rd hit outside 300s window
        _evt("e6", t0 + timedelta(seconds=600), "203.0.113.5"),
        # Negative: below severity_min
        _evt("e7", t0 + timedelta(seconds=40), "203.0.113.5", sev=1),
    ]
    alerts = evaluate_window(events, rule)
    assert len(alerts) == 1
    a = alerts[0]
    assert a.group_value == "198.51.100.1"
    assert a.hit_count == 3
    assert a.tlp == "TLP:AMBER"
    assert a.event_uids == ("e1", "e2", "e3")
    # Replay produces identical deterministic dedup_key.
    replay = evaluate_window(events, rule)
    assert [x.dedup_key for x in replay] == [a.dedup_key]


async def test_correlation_evaluate_store(sm: SM) -> None:
    t0 = datetime(2026, 12, 23, 12, 0, tzinfo=UTC)
    async with sm() as s, s.begin():
        for i in range(3):
            s.add(
                OcsfEvent(
                    org_id="acme",
                    event_uid=f"c-{i}",
                    class_uid=3002,
                    category_uid=3,
                    activity_id=1,
                    severity_id=3,
                    event_ts=t0 + timedelta(seconds=i * 20),
                    ingest_ts=t0,
                    source="ssh",
                    tlp="TLP:GREEN",
                    message="auth fail",
                    payload={"src_ip": "198.51.100.42"},
                    raw_sha256="a" * 64,
                )
            )
    rule = CorrelationRule(
        id="ssh_bf",
        title="SSH brute force",
        tactic="credential-access",
        technique="T1110",
        window_seconds=120,
        threshold=3,
        group_by="src_ip",
        class_uid=3002,
    )
    hits = await evaluate_store(sm, [rule], since=t0 - timedelta(minutes=1), now=t0 + timedelta(minutes=5))
    assert len(hits) == 1
    assert hits[0].group_value == "198.51.100.42"
