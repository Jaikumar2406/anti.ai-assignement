"""Collection orchestration: run collectors, persist raw items and extract IoCs."""

import hashlib

from sqlalchemy.orm import Session

from ..extraction.pipeline import process_pending
from ..models import CollectorRun, RawItem, Source
from ..models.base import utcnow
from .registry import get_collector


def _content_hash(content: str) -> str:
    return hashlib.sha256(content.encode("utf-8")).hexdigest()


def run_collectors(db: Session, names: list[str] | None = None) -> list[int]:
    query = db.query(Source).filter(Source.enabled.is_(True))
    if names:
        query = query.filter(Source.name.in_(names))
    sources = query.order_by(Source.name).all()

    run_ids: list[int] = []
    for source in sources:
        started = utcnow()
        run = CollectorRun(source_id=source.id, started_at=started, status="running")
        db.add(run)
        db.commit()
        db.refresh(run)
        run_ids.append(run.id)

        try:
            collector = get_collector(source.name)
            fetched = collector.collect(since=source.last_run_at)
        except Exception as exc:  # noqa: BLE001 - one failing source must not stop the run
            run.status = "failed"
            run.error = str(exc)
            run.finished_at = utcnow()
            db.commit()
            continue

        seen: set[str] = set()
        for item in fetched:
            digest = _content_hash(item.content)
            if digest in seen:
                continue
            seen.add(digest)
            exists = (
                db.query(RawItem.id)
                .filter(RawItem.source_id == source.id, RawItem.content_hash == digest)
                .first()
            )
            if exists:
                continue
            db.add(
                RawItem(
                    source_id=source.id,
                    external_id=item.external_id,
                    url=item.url,
                    content=item.content,
                    content_hash=digest,
                    fetched_at=utcnow(),
                    published_at=item.published_at,
                    processed=False,
                )
            )

        db.flush()
        try:
            totals = process_pending(db, source_id=source.id)
            run.status = "success"
            run.iocs_new = totals["iocs_new"]
        except Exception as exc:  # noqa: BLE001 - extraction failure should not lose the run
            run.status = "partial"
            run.error = f"extraction failed: {exc}"

        finished = utcnow()
        source.last_run_at = finished
        run.items_fetched = len(fetched)
        run.finished_at = finished
        db.commit()

    return run_ids
