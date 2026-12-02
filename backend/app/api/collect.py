"""Manual collection trigger and run history endpoints."""

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from ..collectors.runner import run_collectors
from ..db import get_db
from ..models import CollectorRun, Source
from ..schemas.common import Page
from ..schemas.source import CollectRequest, CollectRunOut, CollectRunResponse

router = APIRouter(prefix="/collect", tags=["collect"])


@router.post("/run", response_model=CollectRunResponse, status_code=202)
def trigger_collection(payload: CollectRequest | None = None, db: Session = Depends(get_db)):
    names = payload.sources if payload else None
    run_ids = run_collectors(db, names)
    return CollectRunResponse(run_ids=run_ids, status="started")


@router.get("/runs", response_model=Page[CollectRunOut])
def list_runs(
    source: str | None = None,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=200),
    db: Session = Depends(get_db),
):
    query = db.query(CollectorRun, Source.name).join(Source, CollectorRun.source_id == Source.id)
    if source:
        query = query.filter(Source.name == source)

    total = query.count()
    rows = (
        query.order_by(CollectorRun.id.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
        .all()
    )
    items = [
        CollectRunOut(
            id=run.id,
            source=source_name,
            status=run.status,
            items_fetched=run.items_fetched,
            iocs_new=run.iocs_new,
            started_at=run.started_at,
            finished_at=run.finished_at,
            error=run.error,
        )
        for run, source_name in rows
    ]
    return Page(items=items, page=page, page_size=page_size, total=total)
