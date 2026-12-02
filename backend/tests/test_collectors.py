"""Collector and collection-runner tests."""

import httpx
import pytest

from app.collectors.base import BaseCollector, RawItemData
from app.collectors.feodo import FeodoCollector
from app.collectors.registry import register_collector
from app.collectors.runner import run_collectors
from app.collectors.sim_forum import SimulatedForumCollector
from app.collectors.threatfox import ThreatFoxCollector
from app.models import IOC, CollectorRun, RawItem, Source


class FakeCollector(BaseCollector):
    name = "fake"
    reliability = 0.5

    def collect(self, since=None):
        return [
            RawItemData(content="indicator 45.12.33.9", external_id="1"),
            RawItemData(content="indicator 198.51.100.23", external_id="2"),
        ]


def test_feodo_collector_parses_json():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json=[
                {
                    "ip_address": "45.12.33.9",
                    "port": 4444,
                    "first_seen": "2026-11-28T10:30:00Z",
                    "malware": "Emotet",
                }
            ],
        )

    collector = FeodoCollector(transport=httpx.MockTransport(handler))
    items = collector.collect()

    assert len(items) == 1
    assert items[0].external_id == "45.12.33.9"
    assert "45.12.33.9" in items[0].content
    assert items[0].published_at is not None


def test_threatfox_requires_auth_key():
    with pytest.raises(ValueError):
        ThreatFoxCollector(auth_key="").collect()


def test_threatfox_collector_parses_payload():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "query_status": "ok",
                "data": [
                    {
                        "id": "123",
                        "ioc": "45.12.33.9:4444",
                        "ioc_type": "ip:port",
                        "threat_type": "botnet_cc",
                        "malware": "Emotet",
                        "first_seen": "2026-11-28T10:30:00Z",
                    }
                ],
            },
        )

    collector = ThreatFoxCollector(auth_key="test", transport=httpx.MockTransport(handler))
    items = collector.collect()

    assert len(items) == 1
    assert "45.12.33.9" in items[0].content


def test_sim_forum_collector_loads_sample_posts():
    items = SimulatedForumCollector().collect()

    assert len(items) >= 3
    assert any("45[.]12[.]33[.]9" in item.content for item in items)


def test_runner_stores_raw_items_extracts_iocs_and_dedupes(db_session):
    register_collector(FakeCollector)
    db_session.add(Source(name="fake", type="feed", reliability=0.5, enabled=True))
    db_session.commit()

    run_ids = run_collectors(db_session, ["fake"])
    assert len(run_ids) == 1

    run = db_session.query(CollectorRun).one()
    assert run.status == "success"
    assert run.items_fetched == 2
    assert run.iocs_new == 1
    assert db_session.query(RawItem).count() == 2
    assert db_session.query(IOC).filter_by(value="45.12.33.9").count() == 1

    run_collectors(db_session, ["fake"])
    assert db_session.query(RawItem).count() == 2
    assert db_session.query(IOC).count() == 1


def test_runner_dedupes_identical_items_in_one_batch(db_session):
    class DuplicateCollector(BaseCollector):
        name = "dupe"
        reliability = 0.5

        def collect(self, since=None):
            return [
                RawItemData(content="same payload", external_id="1"),
                RawItemData(content="same payload", external_id="2"),
            ]

    register_collector(DuplicateCollector)
    db_session.add(Source(name="dupe", type="feed", reliability=0.5, enabled=True))
    db_session.commit()

    run_collectors(db_session, ["dupe"])

    assert db_session.query(RawItem).count() == 1


def test_runner_marks_failure_and_continues(db_session):
    db_session.add(Source(name="missing", type="feed", reliability=0.5, enabled=True))
    db_session.commit()

    run_collectors(db_session, ["missing"])

    run = db_session.query(CollectorRun).one()
    assert run.status == "failed"
    assert "No collector registered" in run.error
