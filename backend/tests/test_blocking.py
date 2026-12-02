"""Alert approval, blocking, unblocking, allowlist and audit tests."""

import app.api.alerts as alerts_api
from app.adapters.base import BlockResult
from app.adapters.mock import MockPlatformAdapter
from app.config import settings
from app.models import (
    IOC,
    Alert,
    AllowlistEntry,
    AuditLog,
    BlockAction,
    IOCSighting,
    RawItem,
    Source,
    utcnow,
)

AUTH = {"X-API-Key": settings.api_key}


def _seed_ioc(db, value="45.12.33.9", reliability=0.9):
    now = utcnow()
    ioc = IOC(
        type="ipv4",
        value=value,
        threat_category="c2",
        threat_actor="Emotet",
        confidence=80,
        severity="high",
        status="flagged",
        first_seen=now,
        last_seen=now,
    )
    db.add(ioc)
    db.flush()
    source = Source(name=f"src-{value}", type="feed", reliability=reliability)
    db.add(source)
    db.flush()
    raw = RawItem(
        source_id=source.id, content=value, content_hash=f"h-{value}", fetched_at=now
    )
    db.add(raw)
    db.flush()
    db.add(
        IOCSighting(ioc_id=ioc.id, source_id=source.id, raw_item_id=raw.id, seen_at=now)
    )
    db.commit()
    db.refresh(ioc)
    return ioc


def _alert(db, *, status="pending_approval", value="45.12.33.9"):
    ioc = _seed_ioc(db, value=value)
    alert = Alert(
        ioc_id=ioc.id,
        type="honeypot_match",
        title=f"Emotet {value} attacking HP-02",
        severity="high",
        confidence=80,
        status=status,
        summary={
            "sources": ["src-45.12.33.9"],
            "honeypot_hits": {"total": 12, "honeypots": ["HP-02"], "ports": [22]},
            "score_breakdown": [{"factor": "honeypot_hits:12", "points": 40}],
        },
    )
    db.add(alert)
    db.commit()
    db.refresh(alert)
    return ioc, alert


def test_list_and_detail_alert(client, db_session):
    _ioc, alert = _alert(db_session)

    listing = client.get("/api/v1/alerts", headers=AUTH).json()
    assert listing["total"] == 1
    assert listing["items"][0]["ip"] == "45.12.33.9"

    detail = client.get(f"/api/v1/alerts/{alert.id}", headers=AUTH).json()
    assert detail["ioc"]["value"] == "45.12.33.9"
    assert detail["actions"] == ["approve", "reject", "allowlist"]
    assert detail["honeypot_hits"]["total"] == 12


def test_approve_blocks_and_audits(client, db_session):
    ioc, alert = _alert(db_session)

    response = client.post(
        f"/api/v1/alerts/{alert.id}/approve",
        headers=AUTH,
        json={"approved_by": "analyst1", "reason": "Confirmed C2"},
    )
    assert response.status_code == 200
    body = response.json()
    assert body["action"] == "blocked"
    assert body["platform_response"]["mock"] is True

    db_session.refresh(ioc)
    db_session.refresh(alert)
    assert ioc.status == "blocked"
    assert alert.status == "blocked"
    block = db_session.query(BlockAction).one()
    assert block.result == "success"
    assert db_session.query(AuditLog).filter_by(action="block").count() == 1

    checked = client.get("/api/v1/check/45.12.33.9", headers=AUTH).json()
    assert checked["status"] == "blocked"


def test_approve_refuses_allowlisted_ip(client, db_session):
    ioc, alert = _alert(db_session)
    db_session.add(AllowlistEntry(cidr="45.12.33.9/32", reason="Protected"))
    db_session.commit()

    response = client.post(
        f"/api/v1/alerts/{alert.id}/approve",
        headers=AUTH,
        json={"approved_by": "analyst1"},
    )
    assert response.status_code == 403
    assert response.json()["error"]["code"] == "IP_ALLOWLISTED"

    db_session.refresh(ioc)
    assert ioc.status != "blocked"
    assert db_session.query(BlockAction).one().result == "refused_allowlisted"
    assert (
        db_session.query(BlockAction).filter_by(result="success").count() == 0
    )


def test_approve_rejects_double_block(client, db_session):
    ioc, alert = _alert(db_session)
    db_session.add(
        BlockAction(
            ioc_id=ioc.id, ip=ioc.value, action="block", result="success", approved_by="a"
        )
    )
    db_session.commit()

    response = client.post(
        f"/api/v1/alerts/{alert.id}/approve", headers=AUTH, json={}
    )
    assert response.status_code == 409
    assert response.json()["error"]["code"] == "ALREADY_BLOCKED"


def test_platform_failure_leaves_ioc_unblocked(client, db_session, monkeypatch):
    class FailingAdapter(MockPlatformAdapter):
        def block_ip(self, ip: str, reason: str) -> BlockResult:
            return BlockResult(success=False, message="firewall unavailable")

    monkeypatch.setattr(alerts_api, "get_adapter", lambda: FailingAdapter())
    ioc, alert = _alert(db_session)

    response = client.post(
        f"/api/v1/alerts/{alert.id}/approve", headers=AUTH, json={"approved_by": "a"}
    )
    assert response.status_code == 502
    assert response.json()["error"]["code"] == "PLATFORM_ERROR"

    db_session.refresh(ioc)
    db_session.refresh(alert)
    assert ioc.status == "flagged"
    assert alert.status == "pending_approval"
    assert db_session.query(BlockAction).one().result == "failed"


def test_reject_alert(client, db_session):
    ioc, alert = _alert(db_session)

    response = client.post(
        f"/api/v1/alerts/{alert.id}/reject",
        headers=AUTH,
        json={"rejected_by": "analyst1", "reason": "Shared hosting"},
    )
    assert response.status_code == 200
    assert response.json()["action"] == "rejected"

    db_session.refresh(ioc)
    db_session.refresh(alert)
    assert ioc.status == "rejected"
    assert alert.status == "rejected"


def test_allowlist_from_alert(client, db_session):
    ioc, alert = _alert(db_session)

    response = client.post(
        f"/api/v1/alerts/{alert.id}/allowlist",
        headers=AUTH,
        json={"added_by": "analyst1", "reason": "Our CDN"},
    )
    assert response.status_code == 200
    assert response.json()["action"] == "allowlisted"

    db_session.refresh(ioc)
    db_session.refresh(alert)
    assert alert.status == "closed"
    assert ioc.status == "allowlisted"
    assert ioc.confidence == 0
    entry = db_session.query(AllowlistEntry).filter_by(cidr="45.12.33.9/32").one()
    assert entry.origin == "user"


def test_unblock_flow(client, db_session):
    ioc, alert = _alert(db_session, status="blocked")
    ioc.status = "blocked"
    db_session.add(
        BlockAction(
            alert_id=alert.id, ioc_id=ioc.id, ip=ioc.value, action="block", result="success"
        )
    )
    db_session.commit()

    response = client.post(
        "/api/v1/blocks/45.12.33.9/unblock",
        headers=AUTH,
        json={"requested_by": "analyst1", "reason": "False positive"},
    )
    assert response.status_code == 200
    assert response.json()["action"] == "unblocked"

    db_session.refresh(ioc)
    assert ioc.status == "unblocked"
    unblock = db_session.query(BlockAction).filter_by(action="unblock").one()
    assert unblock.result == "success"
    assert db_session.query(AuditLog).filter_by(action="unblock").count() == 1

    blocks = client.get("/api/v1/blocks", headers=AUTH).json()
    assert blocks["total"] == 2


def test_unblock_refuses_unblocked_ip(client, db_session):
    _seed_ioc(db_session)
    response = client.post(
        "/api/v1/blocks/45.12.33.9/unblock", headers=AUTH, json={}
    )
    assert response.status_code == 409
    assert response.json()["error"]["code"] == "NOT_BLOCKED"


def test_allowlist_crud_rescores_ioc(client, db_session):
    ioc = _seed_ioc(db_session, value="8.8.8.8")

    created = client.post(
        "/api/v1/allowlist",
        headers=AUTH,
        json={"cidr": "8.8.8.8", "reason": "Google DNS", "created_by": "analyst1"},
    )
    assert created.status_code == 201
    assert created.json()["cidr"] == "8.8.8.8/32"

    db_session.refresh(ioc)
    assert ioc.status == "allowlisted"
    assert ioc.confidence == 0

    duplicate = client.post(
        "/api/v1/allowlist", headers=AUTH, json={"cidr": "8.8.8.8/32"}
    )
    assert duplicate.status_code == 409
    assert duplicate.json()["error"]["code"] == "ALREADY_ALLOWLISTED"

    invalid = client.post("/api/v1/allowlist", headers=AUTH, json={"cidr": "nope"})
    assert invalid.status_code == 400
    assert invalid.json()["error"]["code"] == "INVALID_CIDR"

    listing = client.get("/api/v1/allowlist", headers=AUTH).json()
    assert len(listing) == 1

    deleted = client.delete(f"/api/v1/allowlist/{listing[0]['id']}", headers=AUTH)
    assert deleted.status_code == 200
    assert deleted.json()["deleted"] is True


def test_protected_allowlist_entry_cannot_be_deleted(client, db_session):
    db_session.add(
        AllowlistEntry(cidr="192.0.2.10/32", origin="protected_asset", reason="HP-01")
    )
    db_session.commit()
    entry = db_session.query(AllowlistEntry).one()

    response = client.delete(f"/api/v1/allowlist/{entry.id}", headers=AUTH)
    assert response.status_code == 403
    assert response.json()["error"]["code"] == "PROTECTED_ASSET"
