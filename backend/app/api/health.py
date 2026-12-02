"""Health check endpoint."""

from datetime import datetime, timezone

from fastapi import APIRouter, Depends
from sqlalchemy import text
from sqlalchemy.orm import Session

from ..config import settings
from ..db import get_db

router = APIRouter(tags=["health"])


@router.get("/keep-alive")
def keep_alive() -> dict:
    return {"status": "ok", "timestamp": datetime.now(timezone.utc).isoformat()}  # noqa: UP017


@router.get("/health")
def health(db: Session = Depends(get_db)) -> dict:
    db_status = "ok"
    try:
        db.execute(text("SELECT 1"))
    except Exception:  # noqa: BLE001 - report degraded instead of crashing
        db_status = "error"

    return {
        "status": "ok" if db_status == "ok" else "degraded",
        "db": db_status,
        "adapter": settings.platform_adapter,
        "version": "0.1.0",
    }
