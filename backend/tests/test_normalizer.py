"""Normalization and dedupe tests."""

import hashlib

from app.extraction.extractor import extract
from app.extraction.normalizer import normalize
from app.models import IOC, IOCSighting, RawItem, Source
from app.models.base import utcnow


def _raw_item(db, source, content):
    raw = RawItem(
        source_id=source.id,
        content=content,
        content_hash=hashlib.sha256(content.encode("utf-8")).hexdigest(),
        fetched_at=utcnow(),
    )
    db.add(raw)
    db.commit()
    db.refresh(raw)
    return raw


def test_same_ioc_from_two_sources_is_one_record(db_session):
    source_a = Source(name="a", type="feed", reliability=0.8)
    source_b = Source(name="b", type="forum", reliability=0.4)
    db_session.add_all([source_a, source_b])
    db_session.commit()

    raw_a = _raw_item(db_session, source_a, "C2 at 45.12.33.9")
    raw_b = _raw_item(db_session, source_b, "same C2 45.12.33.9 again")

    normalize(db_session, extract(raw_a.content).indicators, source_a.id, raw_a.id)
    normalize(db_session, extract(raw_b.content).indicators, source_b.id, raw_b.id)
    db_session.commit()

    iocs = db_session.query(IOC).all()
    assert len(iocs) == 1
    assert iocs[0].source_count == 2
    assert db_session.query(IOCSighting).count() == 2


def test_duplicate_sighting_is_not_created(db_session):
    source = Source(name="s", type="feed", reliability=0.5)
    db_session.add(source)
    db_session.commit()

    raw = _raw_item(db_session, source, "bruteforce 45.12.33.9")
    indicators = extract(raw.content).indicators

    normalize(db_session, indicators, source.id, raw.id)
    normalize(db_session, indicators, source.id, raw.id)
    db_session.commit()

    assert db_session.query(IOC).count() == 1
    assert db_session.query(IOCSighting).count() == 1
