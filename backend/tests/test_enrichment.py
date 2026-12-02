"""Enrichment provider, caching and failure tests."""

import httpx

from app.enrichment.abuseipdb import AbuseIPDBEnricher
from app.enrichment.greynoise import GreyNoiseEnricher
from app.enrichment.service import enrich_ioc
from app.models import IOC, Enrichment
from app.models.base import utcnow


def _ioc(db, *, value="45.12.33.9", ioc_type="ipv4"):
    ioc = IOC(type=ioc_type, value=value, threat_category="c2", first_seen=utcnow())
    db.add(ioc)
    db.commit()
    db.refresh(ioc)
    return ioc


def test_abuseipdb_maps_malicious_verdict():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "data": {
                    "ipAddress": "45.12.33.9",
                    "abuseConfidenceScore": 98,
                    "countryCode": "NL",
                    "isp": "ExampleHost",
                    "totalReports": 300,
                }
            },
        )

    enricher = AbuseIPDBEnricher(api_key="k", transport=httpx.MockTransport(handler))
    result = enricher.enrich(type("I", (), {"value": "45.12.33.9"})())

    assert result.provider == "abuseipdb"
    assert result.verdict == "malicious"
    assert result.score == 98
    assert result.raw["countryCode"] == "NL"


def test_abuseipdb_zero_score_is_clean():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200, json={"data": {"ipAddress": "8.8.8.8", "abuseConfidenceScore": 0}}
        )

    enricher = AbuseIPDBEnricher(api_key="k", transport=httpx.MockTransport(handler))
    result = enricher.enrich(type("I", (), {"value": "8.8.8.8"})())

    assert result.verdict == "clean"
    assert result.score == 0


def test_greynoise_benign_classification():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "ip": "8.8.8.8",
                "noise": False,
                "riot": True,
                "classification": "benign",
                "name": "Google Public DNS",
            },
        )

    enricher = GreyNoiseEnricher(api_key="k", transport=httpx.MockTransport(handler))
    result = enricher.enrich(type("I", (), {"value": "8.8.8.8"})())

    assert result.verdict == "benign"
    assert result.score == 0


def test_greynoise_malicious_classification():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200, json={"ip": "45.12.33.9", "classification": "malicious", "noise": True}
        )

    enricher = GreyNoiseEnricher(api_key="k", transport=httpx.MockTransport(handler))
    result = enricher.enrich(type("I", (), {"value": "45.12.33.9"})())

    assert result.verdict == "malicious"
    assert result.score == 100


def test_service_caches_results_until_ttl(db_session):
    calls = {"count": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        calls["count"] += 1
        return httpx.Response(200, json={"data": {"abuseConfidenceScore": 90}})

    ioc = _ioc(db_session)
    enricher = AbuseIPDBEnricher(api_key="k", transport=httpx.MockTransport(handler))

    first = enrich_ioc(db_session, ioc, enrichers=[enricher])
    second = enrich_ioc(db_session, ioc, enrichers=[enricher])
    db_session.commit()

    assert calls["count"] == 1
    assert len(first) == 1
    assert second[0].id == first[0].id
    assert db_session.query(Enrichment).count() == 1


def test_service_skips_disabled_providers(db_session):
    ioc = _ioc(db_session)
    rows = enrich_ioc(db_session, ioc, enrichers=[AbuseIPDBEnricher()])
    assert rows == []
    assert db_session.query(Enrichment).count() == 0


def test_service_skips_unsupported_types(db_session):
    ioc = _ioc(db_session, value="lockbitsupp.top", ioc_type="domain")

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"data": {"abuseConfidenceScore": 90}})

    enricher = AbuseIPDBEnricher(api_key="k", transport=httpx.MockTransport(handler))
    assert enrich_ioc(db_session, ioc, enrichers=[enricher]) == []


def test_provider_failure_is_recorded_as_unknown(db_session):
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("provider down")

    ioc = _ioc(db_session)
    enricher = AbuseIPDBEnricher(api_key="k", transport=httpx.MockTransport(handler))

    rows = enrich_ioc(db_session, ioc, enrichers=[enricher])
    db_session.commit()

    assert len(rows) == 1
    assert rows[0].verdict == "unknown"
    assert "provider down" in rows[0].raw["error"]
