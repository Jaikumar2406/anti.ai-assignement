"""Normalize extracted indicators and dedupe into IoC records."""

from dataclasses import dataclass, field

from sqlalchemy import func
from sqlalchemy.orm import Session

from ..models import IOC, IOCSighting
from ..models.base import utcnow
from .extractor import ExtractedIndicator


@dataclass
class NormalizeResult:
    iocs_new: int = 0
    iocs_updated: int = 0
    sightings_new: int = 0
    ioc_ids: set[int] = field(default_factory=set)


def normalize(
    db: Session,
    indicators: list[ExtractedIndicator],
    source_id: int,
    raw_item_id: int,
) -> NormalizeResult:
    result = NormalizeResult()
    now = utcnow()

    for indicator in indicators:
        ioc = (
            db.query(IOC)
            .filter(IOC.type == indicator.type, IOC.value == indicator.value)
            .one_or_none()
        )

        if ioc is None:
            ioc = IOC(
                type=indicator.type,
                value=indicator.value,
                threat_category=indicator.threat_category or "unknown",
                threat_actor=indicator.threat_actor,
                technique=indicator.technique,
                context=indicator.context or None,
                port=indicator.port,
                first_seen=now,
                last_seen=now,
                source_count=1,
            )
            db.add(ioc)
            db.flush()
            result.iocs_new += 1
        else:
            ioc.last_seen = now
            if ioc.first_seen is None:
                ioc.first_seen = now
            if indicator.port and ioc.port is None:
                ioc.port = indicator.port
            if not ioc.context and indicator.context:
                ioc.context = indicator.context
            if (ioc.threat_category in (None, "unknown")) and indicator.threat_category:
                ioc.threat_category = indicator.threat_category
            if not ioc.threat_actor and indicator.threat_actor:
                ioc.threat_actor = indicator.threat_actor
            if not ioc.technique and indicator.technique:
                ioc.technique = indicator.technique
            result.iocs_updated += 1

        sighting = (
            db.query(IOCSighting)
            .filter(
                IOCSighting.ioc_id == ioc.id,
                IOCSighting.source_id == source_id,
                IOCSighting.raw_item_id == raw_item_id,
            )
            .first()
        )
        if sighting is None:
            db.add(
                IOCSighting(
                    ioc_id=ioc.id,
                    source_id=source_id,
                    raw_item_id=raw_item_id,
                    seen_at=now,
                    context=indicator.context or None,
                )
            )
            result.sightings_new += 1

        result.ioc_ids.add(ioc.id)

    db.flush()

    for ioc_id in result.ioc_ids:
        source_count = (
            db.query(func.count(func.distinct(IOCSighting.source_id)))
            .filter(IOCSighting.ioc_id == ioc_id)
            .scalar()
        )
        ioc = db.get(IOC, ioc_id)
        if ioc is not None:
            ioc.source_count = max(1, int(source_count or 1))

    return result
