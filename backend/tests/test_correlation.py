"""Honeypot correlation, re-scoring and alert tests."""

from app.adapters.base import PlatformAttack
from app.adapters.mock import MockPlatformAdapter
from app.correlation.service import ingest_events, sync_and_correlate
from app.models import (
    IOC,
    Alert,
    AllowlistEntry,
    HoneypotEvent,
    IOCSighting,
    RawItem,
    Source,
    utcnow,
)


def _seed_ioc(db, *, value="45.12.33.9", category="c2", reliabilities=(0.85, 0.9)):
    now = utcnow()
    ioc = IOC(
        type="ipv4", value=value, threat_category=category, first_seen=now, last_seen=now
    )
    db.add(ioc)
    db.flush()
    for index, reliability in enumerate(reliabilities):
        source = Source(name=f"src-{index}", type="feed", reliability=reliability)
        db.add(source)
        db.flush()
        raw = RawItem(
            source_id=source.id,
            content=value,
            content_hash=f"h-{index}",
            fetched_at=now,
        )
        db.add(raw)
        db.flush()
        db.add(
            IOCSighting(
                ioc_id=ioc.id,
                source_id=source.id,
                raw_item_id=raw.id,
                seen_at=now,
            )
        )
    db.commit()
    db.refresh(ioc)
    return ioc


def _attack(ip="45.12.33.9", external_id="evt-1", **kwargs):
    return PlatformAttack(
        attacker_ip=ip,
        honeypot_id=kwargs.get("honeypot_id", "HP-02"),
        port=kwargs.get("port", 22),
        protocol=kwargs.get("protocol", "ssh"),
        attack_type=kwargs.get("attack_type", "ssh_bruteforce"),
        occurred_at=utcnow(),
        external_id=external_id,
    )


class RecordingAdapter(MockPlatformAdapter):
    def __init__(self):
        super().__init__()
        self.pushed: list[int] = []

    def push_alert(self, alert) -> None:
        self.pushed.append(alert.id)


def test_ingest_matches_ioc_rescores_and_raises_alert(db_session):
    ioc = _seed_ioc(db_session)
    adapter = RecordingAdapter()
    attacks = [_attack(external_id=f"evt-{index}") for index in range(12)]

    result = ingest_events(db_session, attacks, adapter=adapter)
    db_session.commit()

    assert result.ingested == 12
    assert result.matched == 12
    assert result.alerts_created == 1
    assert result.alert_ids == [adapter.pushed[0]]

    db_session.refresh(ioc)
    assert ioc.honeypot_hit_count == 12
    assert ioc.confidence == 80
    assert ioc.status == "flagged"

    alert = db_session.query(Alert).one()
    assert alert.status == "pending_approval"
    assert alert.severity == "high"
    assert alert.summary["honeypot_hits"]["total"] == 12
    assert alert.summary["honeypot_hits"]["honeypots"] == ["HP-02"]
    assert alert.pushed_to_platform is True

    events = db_session.query(HoneypotEvent).all()
    assert all(event.matched_ioc_id == ioc.id for event in events)


def test_duplicate_external_ids_are_skipped(db_session):
    _seed_ioc(db_session)
    attack = _attack(external_id="dupe-1")

    first = ingest_events(db_session, [attack])
    second = ingest_events(db_session, [attack])
    db_session.commit()

    assert first.ingested == 1
    assert second.ingested == 0
    assert db_session.query(HoneypotEvent).count() == 1


def test_unmatched_event_creates_no_alert(db_session):
    result = ingest_events(db_session, [_attack(ip="203.0.113.77", external_id="x-1")])
    db_session.commit()

    assert result.ingested == 1
    assert result.matched == 0
    assert result.alerts_created == 0
    assert db_session.query(Alert).count() == 0
    assert db_session.query(HoneypotEvent).one().matched_ioc_id is None


def test_allowlisted_ioc_is_never_alerted(db_session):
    ioc = _seed_ioc(db_session, value="8.8.8.8", reliabilities=(0.9,))
    db_session.add(AllowlistEntry(cidr="8.8.8.8/32", reason="Google DNS"))
    db_session.commit()

    result = ingest_events(db_session, [_attack(ip="8.8.8.8", external_id="al-1")])
    db_session.commit()

    db_session.refresh(ioc)
    assert result.matched == 1
    assert result.alerts_created == 0
    assert ioc.status == "allowlisted"
    assert ioc.confidence == 0
    assert db_session.query(Alert).count() == 0


def test_alert_updates_instead_of_duplicating(db_session):
    ioc = _seed_ioc(db_session, reliabilities=(0.85,))

    first = ingest_events(db_session, [_attack(external_id="up-1")])
    second = ingest_events(db_session, [_attack(external_id="up-2")])
    db_session.commit()

    assert first.alerts_created == 1
    assert second.alerts_created == 0
    assert db_session.query(Alert).count() == 1

    db_session.refresh(ioc)
    alert = db_session.query(Alert).one()
    assert ioc.honeypot_hit_count == 2
    assert alert.summary["honeypot_hits"]["total"] == 2


def test_late_ioc_links_previous_events(db_session):
    ingest_events(
        db_session,
        [
            _attack(external_id="pre-1"),
            _attack(external_id="pre-2"),
        ],
    )
    db_session.commit()

    ioc = _seed_ioc(db_session)
    ingest_events(db_session, [_attack(external_id="post-1")])
    db_session.commit()

    db_session.refresh(ioc)
    assert ioc.honeypot_hit_count == 3
    assert (
        db_session.query(HoneypotEvent)
        .filter(HoneypotEvent.matched_ioc_id == ioc.id)
        .count()
        == 3
    )


def test_sync_and_correlate_uses_mock_sample_events(db_session):
    ioc = _seed_ioc(db_session)
    adapter = MockPlatformAdapter()

    result = sync_and_correlate(db_session, adapter=adapter)
    db_session.commit()

    assert result["events_processed"] >= 14
    assert result["matches"] == 12
    assert db_session.query(HoneypotEvent).count() >= 14

    db_session.refresh(ioc)
    assert ioc.honeypot_hit_count == 12
    assert ioc.status == "flagged"
    assert db_session.query(Alert).count() == 1


def test_mock_adapter_filters_since():
    adapter = MockPlatformAdapter()
    everything = adapter.get_attacks()
    assert len(everything) == 14
    assert adapter.get_attacks(since=utcnow()) == []
