"""STIX 2.1 export tests."""

from app.config import settings
from app.models import IOC, utcnow

AUTH = {"X-API-Key": settings.api_key}


def _ioc(db, value, ioc_type, status):
    now = utcnow()
    ioc = IOC(
        type=ioc_type,
        value=value,
        threat_category="c2",
        threat_actor="Emotet",
        confidence=80,
        severity="high",
        status=status,
        honeypot_hit_count=4,
        first_seen=now,
        last_seen=now,
    )
    db.add(ioc)
    return ioc


def test_export_stix_includes_confirmed_iocs_only(client, db_session):
    _ioc(db_session, "45.12.33.9", "ipv4", "flagged")
    _ioc(db_session, "lockbitsupp.top", "domain", "blocked")
    _ioc(db_session, "185.220.101.45", "ipv4", "watch")
    db_session.commit()

    response = client.get("/api/v1/export/stix", headers=AUTH)
    assert response.status_code == 200
    bundle = response.json()
    assert bundle["type"] == "bundle"
    assert bundle["id"].startswith("bundle--")
    assert len(bundle["objects"]) == 2

    by_value = {obj["name"].split()[-1]: obj for obj in bundle["objects"]}
    ip = by_value["45.12.33.9"]
    assert ip["pattern"] == "[ipv4-addr:value = '45.12.33.9']"
    assert ip["pattern_type"] == "stix"
    assert ip["x_dwio_status"] == "flagged"
    assert ip["x_dwio_honeypot_hits"] == 4
    assert by_value["lockbitsupp.top"]["pattern"] == "[domain-name:value = 'lockbitsupp.top']"


def test_export_stix_requires_auth(client):
    assert client.get("/api/v1/export/stix").status_code == 401
