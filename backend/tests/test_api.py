"""API endpoint, auth, extraction and collection-run tests."""

from app.config import settings
from app.models import (
    IOC,
    Alert,
    AllowlistEntry,
    HoneypotEvent,
    IOCSighting,
    RawItem,
    ScoreHistory,
    Source,
    utcnow,
)

AUTH = {"X-API-Key": settings.api_key}


def test_health_needs_no_auth(client):
    response = client.get("/health")
    assert response.status_code == 200
    body = response.json()
    assert body["db"] == "ok"
    assert body["adapter"] == settings.platform_adapter


def test_keep_alive_needs_no_auth(client):
    for path in ("/keep-alive", "/api/v1/keep-alive"):
        response = client.get(path)
        assert response.status_code == 200
        assert response.json()["status"] == "ok"


def test_sources_requires_api_key(client):
    response = client.get("/api/v1/sources")
    assert response.status_code == 401
    assert response.json()["error"]["code"] == "UNAUTHORIZED"


def test_sources_list_empty(client):
    response = client.get("/api/v1/sources", headers=AUTH)
    assert response.status_code == 200
    assert response.json() == []


def test_update_source(client, db_session):
    db_session.add(Source(name="feodo", type="feed", reliability=0.9, enabled=True))
    db_session.commit()
    source = db_session.query(Source).one()

    response = client.patch(
        f"/api/v1/sources/{source.id}",
        headers=AUTH,
        json={"enabled": False, "reliability": 0.75},
    )
    assert response.status_code == 200
    body = response.json()
    assert body["enabled"] is False
    assert body["reliability"] == 0.75


def test_collect_records_failure_for_unimplemented_source(client, db_session):
    db_session.add(Source(name="ghost", type="feed", reliability=0.1, enabled=True))
    db_session.commit()

    response = client.post(
        "/api/v1/collect/run", headers=AUTH, json={"sources": ["ghost"]}
    )
    assert response.status_code == 202
    assert len(response.json()["run_ids"]) == 1

    runs = client.get("/api/v1/collect/runs", headers=AUTH).json()
    assert runs["total"] == 1
    assert runs["items"][0]["source"] == "ghost"
    assert runs["items"][0]["status"] == "failed"


def test_extract_preview_returns_normalized_ioc(client):
    response = client.post(
        "/api/v1/extract",
        headers=AUTH,
        json={"text": "New botnet C2 at 45[.]12[.]33[.]9 port 4444, Emotet related"},
    )
    assert response.status_code == 200

    body = response.json()
    assert body["iocs"][0]["value"] == "45.12.33.9"
    assert body["iocs"][0]["port"] == 4444
    assert body["iocs"][0]["threat_category"] == "c2"
    assert body["discarded"] == []


def test_extract_discards_private_ip(client):
    response = client.post(
        "/api/v1/extract",
        headers=AUTH,
        json={"text": "internal 10.0.0.5 and public 45.12.33.9"},
    )
    body = response.json()

    assert {item["value"] for item in body["iocs"]} == {"45.12.33.9"}
    assert body["discarded"][0]["value"] == "10.0.0.5"
    assert body["discarded"][0]["reason"] == "private_ip"


def test_extract_save_persists_iocs(client, db_session):
    response = client.post(
        "/api/v1/extract",
        headers=AUTH,
        json={"text": "C2 45.12.33.9", "save": True},
    )
    assert response.status_code == 200
    assert db_session.query(IOC).filter_by(value="45.12.33.9").count() == 1


def _seed_ioc(db_session, value="45.12.33.9", category="c2", reliabilities=(0.9,)):
    now = utcnow()
    ioc = IOC(
        type="ipv4", value=value, threat_category=category, first_seen=now, last_seen=now
    )
    db_session.add(ioc)
    db_session.flush()
    for index, reliability in enumerate(reliabilities):
        source = Source(
            name=f"src-{value}-{index}", type="feed", reliability=reliability, enabled=True
        )
        db_session.add(source)
        db_session.flush()
        raw = RawItem(
            source_id=source.id,
            content=value,
            content_hash=f"hash-{value}-{index}",
            fetched_at=now,
        )
        db_session.add(raw)
        db_session.flush()
        db_session.add(
            IOCSighting(
                ioc_id=ioc.id,
                source_id=source.id,
                raw_item_id=raw.id,
                seen_at=now,
            )
        )
    db_session.commit()
    db_session.refresh(ioc)
    return ioc


def test_list_iocs_filters_and_paginates(client, db_session):
    watched = _seed_ioc(db_session, value="45.12.33.9", reliabilities=(0.9, 0.4))
    watched.status = "watch"
    stored = _seed_ioc(db_session, value="91.240.118.172", category="bruteforce")
    stored.status = "stored"
    db_session.commit()

    response = client.get("/api/v1/iocs?status=watch", headers=AUTH)
    assert response.status_code == 200
    body = response.json()
    assert body["total"] == 1
    assert body["items"][0]["value"] == "45.12.33.9"

    search = client.get("/api/v1/iocs?q=91.240", headers=AUTH).json()
    assert search["total"] == 1
    assert search["items"][0]["value"] == "91.240.118.172"


def test_get_ioc_detail_includes_sightings_and_breakdown(client, db_session):
    ioc = _seed_ioc(db_session, reliabilities=(0.9,))

    client.post(f"/api/v1/iocs/{ioc.id}/rescore", headers=AUTH)

    body = client.get(f"/api/v1/iocs/{ioc.id}", headers=AUTH).json()
    assert body["value"] == "45.12.33.9"
    assert body["confidence"] == 18
    assert body["sightings"][0]["source"].startswith("src-45.12.33.9")
    assert body["score_breakdown"][0]["factor"] == "source:src-45.12.33.9-0"


def test_get_ioc_detail_404(client):
    response = client.get("/api/v1/iocs/999", headers=AUTH)
    assert response.status_code == 404
    assert response.json()["error"]["code"] == "NOT_FOUND"


def test_rescore_records_history(client, db_session):
    ioc = _seed_ioc(db_session)
    response = client.post(f"/api/v1/iocs/{ioc.id}/rescore", headers=AUTH)

    assert response.status_code == 200
    assert response.json()["confidence"] == 18
    assert db_session.query(ScoreHistory).count() == 1


def test_check_allowlisted_ip_is_safe(client, db_session):
    db_session.add(AllowlistEntry(cidr="8.8.8.8/32", reason="Google DNS"))
    db_session.commit()

    response = client.get("/api/v1/check/8.8.8.8", headers=AUTH)
    assert response.status_code == 200
    body = response.json()
    assert body["allowlisted"] is True
    assert body["verdict"] == "safe"
    assert body["confidence"] == 0


def test_check_known_ip_returns_score(client, db_session):
    _seed_ioc(db_session)

    response = client.get("/api/v1/check/45.12.33.9", headers=AUTH)
    assert response.status_code == 200
    body = response.json()
    assert body["known"] is True
    assert body["allowlisted"] is False
    assert body["confidence"] == 18
    assert body["verdict"] == "low_risk"
    assert body["reasons"]


def test_check_unknown_ip(client):
    response = client.get("/api/v1/check/203.0.113.250", headers=AUTH)
    assert response.status_code == 200
    body = response.json()
    assert body["known"] is False
    assert body["verdict"] == "unknown"


def test_check_rejects_invalid_ip(client):
    response = client.get("/api/v1/check/not-an-ip", headers=AUTH)
    assert response.status_code == 400
    assert response.json()["error"]["code"] == "INVALID_IP"


def test_ingest_honeypot_event_matches_ioc(client, db_session):
    _seed_ioc(db_session, reliabilities=(0.85, 0.9))
    payload = {
        "events": [
            {
                "attacker_ip": "45.12.33.9",
                "honeypot_id": "HP-02",
                "port": 22,
                "protocol": "ssh",
                "attack_type": "ssh_bruteforce",
                "timestamp": "2026-11-30T10:01:00Z",
                "external_id": "api-1",
            }
        ]
    }

    response = client.post("/api/v1/honeypot/events", headers=AUTH, json=payload)
    assert response.status_code == 201
    body = response.json()
    assert body["ingested"] == 1
    assert body["matched"] == 1
    assert body["alerts_created"] == 1
    assert len(body["alert_ids"]) == 1

    assert db_session.query(Alert).count() == 1
    events = client.get("/api/v1/honeypot/events?matched=true", headers=AUTH).json()
    assert events["total"] == 1
    assert events["items"][0]["honeypot_id"] == "HP-02"

    matches = client.get("/api/v1/honeypot/matches", headers=AUTH).json()
    assert matches[0]["ip"] == "45.12.33.9"
    assert matches[0]["hits"] == 1


def test_correlate_run_uses_sample_events(client, db_session):
    ioc = _seed_ioc(db_session, reliabilities=(0.85, 0.9))

    response = client.post("/api/v1/correlate/run", headers=AUTH)
    assert response.status_code == 200
    body = response.json()
    assert body["events_processed"] == 14
    assert body["matches"] == 12

    assert db_session.query(HoneypotEvent).count() == 14
    assert db_session.query(Alert).count() == 1
    db_session.refresh(ioc)
    assert ioc.confidence == 80
    assert ioc.status == "flagged"
