"""Process pending raw items into normalized IoCs."""

import logging

from sqlalchemy.orm import Session

from ..models import IOC, RawItem
from ..scoring.service import score_ioc
from .extractor import extract
from .normalizer import normalize

logger = logging.getLogger(__name__)


def process_pending(db: Session, source_id: int | None = None) -> dict[str, int]:
    query = db.query(RawItem).filter(RawItem.processed.is_(False))
    if source_id is not None:
        query = query.filter(RawItem.source_id == source_id)

    totals = {"processed": 0, "iocs_new": 0, "iocs_updated": 0, "sightings_new": 0}

    for raw_item in query.order_by(RawItem.id).all():
        try:
            extraction = extract(raw_item.content)
            normalized = normalize(
                db, extraction.indicators, raw_item.source_id, raw_item.id
            )
            totals["iocs_new"] += normalized.iocs_new
            totals["iocs_updated"] += normalized.iocs_updated
            totals["sightings_new"] += normalized.sightings_new
            for ioc_id in sorted(normalized.ioc_ids):
                ioc = db.get(IOC, ioc_id)
                if ioc is not None:
                    score_ioc(db, ioc)
        except Exception:
            logger.exception("Failed to process raw item %s", raw_item.id)
        finally:
            raw_item.processed = True
            totals["processed"] += 1

    db.flush()
    return totals
