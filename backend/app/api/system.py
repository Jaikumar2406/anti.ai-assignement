"""Dashboard stats and runtime settings endpoints."""

from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import func
from sqlalchemy.orm import Session

from ..audit import record_audit
from ..config import settings
from ..db import get_db
from ..models import IOC, Alert, BlockAction, CollectorRun, HoneypotEvent, Setting
from ..models.base import utcnow
from ..schemas.system import SettingsOut, SettingsUpdate, StatsResponse
from ..scoring.engine import DEFAULT_WEIGHTS

router = APIRouter(tags=["system"])

WEIGHT_KEYS = ("source_mention", "honeypot_hit", "enrichment_malicious")


def _setting(db: Session, key: str, default):
    row = db.get(Setting, key)
    return row.value if row is not None else default


@router.get("/stats", response_model=StatsResponse)
def get_stats(db: Session = Depends(get_db)):
    by_status = {
        status: count
        for status, count in db.query(IOC.status, func.count(IOC.id))
        .group_by(IOC.status)
        .all()
    }
    since = utcnow() - timedelta(hours=24)
    return StatsResponse(
        iocs_total=db.query(func.count(IOC.id)).scalar() or 0,
        iocs_by_status=by_status,
        alerts_open=db.query(func.count(Alert.id))
        .filter(Alert.status.in_(("open", "pending_approval")))
        .scalar()
        or 0,
        honeypot_matches_24h=db.query(func.count(HoneypotEvent.id))
        .filter(
            HoneypotEvent.matched_ioc_id.is_not(None),
            HoneypotEvent.occurred_at >= since,
        )
        .scalar()
        or 0,
        blocks_total=db.query(func.count(BlockAction.id))
        .filter(BlockAction.action == "block", BlockAction.result == "success")
        .scalar()
        or 0,
        last_collection_at=db.query(func.max(CollectorRun.started_at)).scalar(),
    )


@router.get("/settings", response_model=SettingsOut)
def get_settings(db: Session = Depends(get_db)):
    weights = _setting(db, "weights", None)
    if not isinstance(weights, dict):
        weights = {key: DEFAULT_WEIGHTS[key] for key in WEIGHT_KEYS}
    return SettingsOut(
        flag_threshold=_setting(db, "flag_threshold", settings.flag_threshold),
        watch_threshold=_setting(db, "watch_threshold", settings.watch_threshold),
        auto_block_enabled=_setting(db, "auto_block_enabled", False),
        weights={key: int(value) for key, value in weights.items()},
    )


@router.put("/settings", response_model=SettingsOut)
def update_settings(payload: SettingsUpdate, db: Session = Depends(get_db)):
    current = get_settings(db)
    updates = payload.model_dump(exclude_unset=True, exclude_none=True)

    flag = updates.get("flag_threshold", current.flag_threshold)
    watch = updates.get("watch_threshold", current.watch_threshold)
    if watch >= flag:
        raise HTTPException(
            status_code=400,
            detail={
                "error": {
                    "code": "INVALID_SETTINGS",
                    "message": "watch_threshold must be lower than flag_threshold.",
                }
            },
        )

    if "weights" in updates:
        updates["weights"] = {**current.weights, **updates["weights"]}

    for key, value in updates.items():
        row = db.get(Setting, key)
        if row is None:
            db.add(Setting(key=key, value=value))
        else:
            row.value = value
            row.updated_at = utcnow()

    record_audit(db, "api", "settings_update", "settings", None, updates)
    db.commit()
    return get_settings(db)
