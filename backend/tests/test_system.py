"""Dashboard stats and runtime settings tests."""

from datetime import timedelta

from app.config import settings
from app.models import (
    IOC,
    Alert,
    AuditLog,
    BlockAction,
    CollectorRun,
    HoneypotEvent,
    Source,
    utcnow,
)
from app.scoring.service import load_config

AUTH = {"X-API-Key": settings.api_key}


def _ioc(db, value, status="stored"):
    now = utcnow()
    ioc = IOC(
        type="ipv4",
        value=value,
        threat_category="c2",
        confidence=10,
        severity="low",
        status=status,
        first_seen=now,
        last_seen=now,
    )
    db.add(ioc)
    db.flush()
    return ioc


def test_stats_empty(client):
    body = client.get("/api/v1/stats", headers=AUTH).json()
    assert body["iocs_total"] == 0
    assert body["iocs_by_status"] == {}
    assert body["alerts_open"] == 0
    assert body["honeypot_matches_24h"] == 0
    assert body["blocks_total"] == 0
    assert body["last_collection_at"] is None


def test_stats_counts(client, db_session):
    now = utcnow()
    ioc = _ioc(db_session, "45.12.33.9", "flagged")
    _ioc(db_session, "185.220.101.45", "blocked")
    db_session.add_all(
        [
            Alert(ioc_id=ioc.id, type="honeypot_match", status="open"),
            Alert(ioc_id=ioc.id, type="honeypot_match", status="pending_approval"),
            Alert(ioc_id=ioc.id, type="honeypot_match", status="closed"),
            HoneypotEvent(
                attacker_ip=ioc.value,
                occurred_at=now - timedelta(hours=1),
                matched_ioc_id=ioc.id,
            ),
            HoneypotEvent(
                attacker_ip=ioc.value,
                occurred_at=now - timedelta(hours=48),
                matched_ioc_id=ioc.id,
            ),
            HoneypotEvent(attacker_ip="203.0.113.77", occurred_at=now),
            BlockAction(ip=ioc.value, action="block", result="success"),
            BlockAction(ip=ioc.value, action="block", result="failed"),
            BlockAction(ip=ioc.value, action="unblock", result="success"),
        ]
    )
    source = Source(name="sim_forum", type="forum", reliability=0.4)
    db_session.add(source)
    db_session.flush()
    db_session.add(
        CollectorRun(source_id=source.id, status="success", started_at=now)
    )
    db_session.commit()

    body = client.get("/api/v1/stats", headers=AUTH).json()
    assert body["iocs_total"] == 2
    assert body["iocs_by_status"] == {"flagged": 1, "blocked": 1}
    assert body["alerts_open"] == 2
    assert body["honeypot_matches_24h"] == 1
    assert body["blocks_total"] == 1
    assert body["last_collection_at"] is not None


def test_get_settings_defaults(client):
    body = client.get("/api/v1/settings", headers=AUTH).json()
    assert body["flag_threshold"] == 70
    assert body["watch_threshold"] == 40
    assert body["auto_block_enabled"] is False
    assert body["weights"] == {
        "source_mention": 20,
        "honeypot_hit": 30,
        "enrichment_malicious": 20,
    }


def test_update_settings_persists_and_audits(client, db_session):
    response = client.put(
        "/api/v1/settings",
        headers=AUTH,
        json={
            "flag_threshold": 80,
            "watch_threshold": 45,
            "auto_block_enabled": True,
            "weights": {"honeypot_hit": 40},
        },
    )
    assert response.status_code == 200
    body = response.json()
    assert body["flag_threshold"] == 80
    assert body["watch_threshold"] == 45
    assert body["auto_block_enabled"] is True
    assert body["weights"]["honeypot_hit"] == 40
    assert body["weights"]["source_mention"] == 20

    config = load_config(db_session)
    assert config.flag_threshold == 80
    assert config.watch_threshold == 45
    assert config.weights["honeypot_hit"] == 40

    audit = db_session.query(AuditLog).filter_by(action="settings_update").one()
    assert audit.details["weights"] == body["weights"]

    again = client.get("/api/v1/settings", headers=AUTH).json()
    assert again["flag_threshold"] == 80


def test_settings_rejects_inverted_thresholds(client):
    response = client.put(
        "/api/v1/settings",
        headers=AUTH,
        json={"flag_threshold": 30, "watch_threshold": 40},
    )
    assert response.status_code == 400
    assert response.json()["error"]["code"] == "INVALID_SETTINGS"


def test_settings_validates_ranges(client):
    response = client.put(
        "/api/v1/settings", headers=AUTH, json={"flag_threshold": 120}
    )
    assert response.status_code == 422
