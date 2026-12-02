"""Scoring engine and allowlist tests."""

from datetime import timedelta

from app.models import (
    IOC,
    AllowlistEntry,
    Honeypot,
    HoneypotEvent,
    IOCSighting,
    RawItem,
    ScoreHistory,
    Setting,
    Source,
    utcnow,
)
from app.scoring.engine import ScoreInput, compute_score
from app.scoring.service import load_config, score_ioc


def _ioc_with_sources(db, reliabilities, *, value="45.12.33.9", category="c2"):
    now = utcnow()
    ioc = IOC(
        type="ipv4",
        value=value,
        threat_category=category,
        first_seen=now,
        last_seen=now,
    )
    db.add(ioc)
    db.flush()
    for index, reliability in enumerate(reliabilities):
        source = Source(name=f"source-{index}", type="feed", reliability=reliability)
        db.add(source)
        db.flush()
        raw = RawItem(
            source_id=source.id,
            content=value,
            content_hash=f"hash-{index}",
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
    db.flush()
    return ioc


def test_allowlisted_always_scores_zero():
    result = compute_score(
        ScoreInput(
            category="c2",
            sources=[("a", 1.0), ("b", 1.0)],
            enrichments=[{"provider": "abuseipdb", "verdict": "malicious", "provider_score": 100}],
            honeypot_hit_count=50,
            allowlisted=True,
        )
    )
    assert result.score == 0
    assert result.status == "allowlisted"
    assert result.severity == "low"
    assert result.breakdown == [{"factor": "allowlist", "points": 0}]


def test_dark_web_only_never_reaches_flagged():
    one_source = compute_score(ScoreInput(category="c2", sources=[("sim_forum", 1.0)]))
    two_sources = compute_score(
        ScoreInput(category="c2", sources=[("sim_forum", 0.4), ("threatfox", 0.85)])
    )
    assert one_source.score == 20
    assert one_source.status == "stored"
    assert two_sources.score == 30
    assert two_sources.status == "stored"


def test_corroborating_source_raises_score():
    single = compute_score(ScoreInput(sources=[("threatfox", 0.85)]))
    corroborated = compute_score(
        ScoreInput(sources=[("threatfox", 0.85), ("sim_forum", 0.40)])
    )
    assert corroborated.score > single.score
    factors = {item["factor"] for item in corroborated.breakdown}
    assert "corroboration" in factors


def test_enrichment_and_honeypot_evidence_can_flag():
    result = compute_score(
        ScoreInput(
            category="c2",
            sources=[("threatfox", 0.85)],
            enrichments=[{"provider": "abuseipdb", "verdict": "malicious", "provider_score": 98}],
            honeypot_hit_count=14,
            honeypot_count=2,
        )
    )
    assert result.score == 82
    assert result.status == "flagged"
    assert result.severity == "high"


def test_clean_provider_reduces_score():
    result = compute_score(
        ScoreInput(
            sources=[("threatfox", 0.85)],
            enrichments=[{"provider": "greynoise", "verdict": "benign", "provider_score": 0}],
        )
    )
    assert result.score == 0
    assert any(item["points"] < 0 for item in result.breakdown)


def test_stale_indicator_is_penalised():
    now = utcnow()
    result = compute_score(
        ScoreInput(sources=[("feodo", 0.9)], last_seen=now - timedelta(days=60)),
        now=now,
    )
    assert result.score == 8
    assert {"factor": "stale_indicator", "points": -10} in result.breakdown


def test_score_is_persisted_with_history(db_session):
    ioc = _ioc_with_sources(db_session, [0.9, 0.4])

    result = score_ioc(db_session, ioc)
    db_session.commit()

    assert ioc.confidence == 31
    assert ioc.status == "stored"
    assert ioc.score_breakdown == result.breakdown
    assert db_session.query(ScoreHistory).count() == 1


def test_allowlisted_ioc_scores_zero_and_marks_status(db_session):
    ioc = _ioc_with_sources(db_session, [0.9])
    db_session.add(AllowlistEntry(cidr="45.12.33.9/32", reason="Test asset"))
    db_session.commit()

    result = score_ioc(db_session, ioc)
    db_session.commit()

    assert result.score == 0
    assert ioc.confidence == 0
    assert ioc.status == "allowlisted"
    assert ioc.severity == "low"


def test_honeypot_hits_are_counted_and_boost_score(db_session):
    ioc = _ioc_with_sources(db_session, [0.85])
    honeypot = Honeypot(external_id="HP-01", name="SSH")
    db_session.add(honeypot)
    db_session.flush()
    for _ in range(3):
        db_session.add(
            HoneypotEvent(
                honeypot_id=honeypot.id,
                attacker_ip=ioc.value,
                attack_type="ssh_login",
                occurred_at=utcnow(),
            )
        )
    db_session.commit()

    score_ioc(db_session, ioc)
    db_session.commit()

    assert ioc.honeypot_hit_count == 3
    assert ioc.confidence == 47
    assert ioc.status == "watch"


def test_rescoring_does_not_downgrade_blocked_status(db_session):
    ioc = _ioc_with_sources(db_session, [0.85])
    ioc.status = "blocked"
    db_session.commit()

    score_ioc(db_session, ioc)
    db_session.commit()

    assert ioc.status == "blocked"


def test_thresholds_and_weights_are_configurable(db_session):
    db_session.add(Setting(key="weights", value={"source_mention": 10}))
    db_session.add(Setting(key="flag_threshold", value=20))
    db_session.commit()

    config = load_config(db_session)
    assert config.weights["source_mention"] == 10
    assert config.flag_threshold == 20

    ioc = _ioc_with_sources(db_session, [0.9])
    result = score_ioc(db_session, ioc, config=config)
    assert result.score == 9
