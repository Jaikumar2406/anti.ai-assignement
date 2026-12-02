"""Alert listing, detail and approve / reject / allowlist actions."""

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from ..adapters.factory import get_adapter
from ..audit import record_audit
from ..db import get_db
from ..models import IOC, Alert, AllowlistEntry, BlockAction, IOCSighting, Source, utcnow
from ..schemas.alert import (
    ActionResult,
    AlertActionRequest,
    AlertDetail,
    AlertOut,
    ApproveResponse,
)
from ..schemas.common import Page
from ..schemas.ioc import ScoreFactor
from ..scoring.allowlist import is_allowlisted

router = APIRouter(tags=["alerts"])

OPEN_STATUSES = ("open", "pending_approval")


def _get_alert(db: Session, alert_id: int) -> Alert:
    alert = db.get(Alert, alert_id)
    if alert is None:
        raise HTTPException(
            status_code=404,
            detail={"error": {"code": "NOT_FOUND", "message": "Alert not found."}},
        )
    return alert


def _ip_for(db: Session, alert: Alert) -> str | None:
    ioc = db.get(IOC, alert.ioc_id)
    return ioc.value if ioc is not None else None


def _out(db: Session, alert: Alert) -> AlertOut:
    return AlertOut(
        id=alert.id,
        ioc_id=alert.ioc_id,
        type=alert.type,
        title=alert.title,
        severity=alert.severity,
        confidence=alert.confidence,
        status=alert.status,
        ip=_ip_for(db, alert),
        created_at=alert.created_at,
        resolved_by=alert.resolved_by,
        resolved_at=alert.resolved_at,
    )


def _cidr(value: str) -> str:
    suffix = "32" if ":" not in value else "128"
    return f"{value}/{suffix}"


def _source_names(db: Session, ioc_id: int) -> list[str]:
    rows = (
        db.query(Source.name)
        .join(IOCSighting, IOCSighting.source_id == Source.id)
        .filter(IOCSighting.ioc_id == ioc_id)
        .distinct()
        .all()
    )
    return sorted(name for (name,) in rows)


@router.get("/alerts", response_model=Page[AlertOut])
def list_alerts(
    status: str | None = None,
    severity: str | None = None,
    type: str | None = None,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=100),
    db: Session = Depends(get_db),
):
    query = db.query(Alert)
    if status:
        query = query.filter(Alert.status == status)
    if severity:
        query = query.filter(Alert.severity == severity)
    if type:
        query = query.filter(Alert.type == type)

    total = query.count()
    rows = (
        query.order_by(Alert.created_at.desc(), Alert.id.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
        .all()
    )
    return Page(items=[_out(db, row) for row in rows], page=page, page_size=page_size, total=total)


@router.get("/alerts/{alert_id}", response_model=AlertDetail)
def get_alert(alert_id: int, db: Session = Depends(get_db)):
    alert = _get_alert(db, alert_id)
    ioc = db.get(IOC, alert.ioc_id)
    summary = alert.summary or {}
    actions = ["approve", "reject", "allowlist"] if alert.status in OPEN_STATUSES else []
    return AlertDetail(
        **_out(db, alert).model_dump(),
        ioc=(
            {
                "id": ioc.id,
                "value": ioc.value,
                "threat_category": ioc.threat_category,
                "threat_actor": ioc.threat_actor,
                "confidence": ioc.confidence,
                "status": ioc.status,
            }
            if ioc is not None
            else {}
        ),
        sources=summary.get("sources") or (_source_names(db, alert.ioc_id) if ioc else []),
        honeypot_hits=summary.get("honeypot_hits") or {},
        score_breakdown=[ScoreFactor(**item) for item in (summary.get("score_breakdown") or [])],
        actions=actions,
    )


@router.post("/alerts/{alert_id}/approve", response_model=ApproveResponse)
def approve_alert(
    alert_id: int, payload: AlertActionRequest, db: Session = Depends(get_db)
):
    alert = _get_alert(db, alert_id)
    ioc = db.get(IOC, alert.ioc_id)
    if ioc is None:
        raise HTTPException(
            status_code=404,
            detail={"error": {"code": "NOT_FOUND", "message": "Alert IoC not found."}},
        )

    already_blocked = (
        db.query(BlockAction)
        .filter(
            BlockAction.ip == ioc.value,
            BlockAction.action == "block",
            BlockAction.result == "success",
        )
        .first()
    )
    if alert.status in ("approved", "blocked") or already_blocked is not None:
        raise HTTPException(
            status_code=409,
            detail={"error": {"code": "ALREADY_BLOCKED", "message": f"{ioc.value} is already blocked."}},
        )

    actor = payload.approved_by
    reason = payload.reason or "Approved via DWIO"

    if is_allowlisted(db, ioc.value):
        db.add(
            BlockAction(
                alert_id=alert.id,
                ioc_id=ioc.id,
                ip=ioc.value,
                action="block",
                approved_by=actor,
                reason=reason,
                result="refused_allowlisted",
            )
        )
        record_audit(db, actor, "block_refused", "ioc", str(ioc.id), {"ip": ioc.value})
        db.commit()
        raise HTTPException(
            status_code=403,
            detail={
                "error": {
                    "code": "IP_ALLOWLISTED",
                    "message": f"{ioc.value} is allowlisted and cannot be blocked.",
                }
            },
        )

    adapter = get_adapter()
    try:
        result = adapter.block_ip(ioc.value, reason)
        succeeded = result.success
        platform_response = {
            "status": "blocked" if succeeded else "failed",
            "rule_id": result.rule_id,
            "message": result.message,
            "mock": adapter.name == "mock",
        }
    except Exception as exc:  # noqa: BLE001 - surface platform failures as 502
        succeeded = False
        platform_response = {"status": "failed", "error": str(exc), "mock": adapter.name == "mock"}

    block = BlockAction(
        alert_id=alert.id,
        ioc_id=ioc.id,
        ip=ioc.value,
        action="block",
        approved_by=actor,
        reason=reason,
        platform_response=platform_response,
        result="success" if succeeded else "failed",
    )
    db.add(block)

    if not succeeded:
        record_audit(db, actor, "block_failed", "ioc", str(ioc.id), platform_response)
        db.commit()
        raise HTTPException(
            status_code=502,
            detail={
                "error": {
                    "code": "PLATFORM_ERROR",
                    "message": "Platform block call failed; IoC was left unblocked.",
                }
            },
        )

    now = utcnow()
    ioc.status = "blocked"
    alert.status = "blocked"
    alert.resolved_by = actor
    alert.resolved_at = now
    record_audit(db, actor, "block", "ioc", str(ioc.id), {"ip": ioc.value, "alert_id": alert.id})
    db.commit()

    return ApproveResponse(
        alert_id=alert.id,
        ip=ioc.value,
        action="blocked",
        approved_by=actor,
        time=now,
        platform_response=platform_response,
    )


@router.post("/alerts/{alert_id}/reject", response_model=ActionResult)
def reject_alert(alert_id: int, payload: AlertActionRequest, db: Session = Depends(get_db)):
    alert = _get_alert(db, alert_id)
    ioc = db.get(IOC, alert.ioc_id)
    actor = payload.rejected_by

    now = utcnow()
    alert.status = "rejected"
    alert.resolved_by = actor
    alert.resolved_at = now
    if ioc is not None:
        ioc.status = "rejected"
    record_audit(db, actor, "reject", "alert", str(alert.id), {"reason": payload.reason})
    db.commit()

    return ActionResult(alert_id=alert.id, ip=ioc.value if ioc else "", action="rejected")


@router.post("/alerts/{alert_id}/allowlist", response_model=ActionResult)
def allowlist_alert(
    alert_id: int, payload: AlertActionRequest, db: Session = Depends(get_db)
):
    alert = _get_alert(db, alert_id)
    ioc = db.get(IOC, alert.ioc_id)
    if ioc is None:
        raise HTTPException(
            status_code=404,
            detail={"error": {"code": "NOT_FOUND", "message": "Alert IoC not found."}},
        )

    actor = payload.added_by
    cidr = _cidr(ioc.value)
    if db.query(AllowlistEntry).filter_by(cidr=cidr).first() is None:
        db.add(
            AllowlistEntry(
                cidr=cidr,
                reason=payload.reason or "Allowlisted from alert",
                origin="user",
                created_by=actor,
            )
        )

    now = utcnow()
    alert.status = "closed"
    alert.resolved_by = actor
    alert.resolved_at = now
    ioc.status = "allowlisted"
    ioc.confidence = 0
    ioc.severity = "low"
    ioc.score_breakdown = [{"factor": "allowlist", "points": 0}]
    record_audit(db, actor, "allowlist_add", "ioc", str(ioc.id), {"ip": ioc.value})
    db.commit()

    return ActionResult(alert_id=alert.id, ip=ioc.value, action="allowlisted")
