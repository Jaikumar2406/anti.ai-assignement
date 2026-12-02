"""Block history and unblock endpoints."""

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from ..adapters.factory import get_adapter
from ..audit import record_audit
from ..db import get_db
from ..models import IOC, Alert, BlockAction
from ..schemas.alert import BlockOut, UnblockRequest, UnblockResponse
from ..schemas.common import Page

router = APIRouter(tags=["blocks"])


@router.get("/blocks", response_model=Page[BlockOut])
def list_blocks(
    ip: str | None = None,
    action: str | None = None,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=100),
    db: Session = Depends(get_db),
):
    query = db.query(BlockAction)
    if ip:
        query = query.filter(BlockAction.ip == ip)
    if action:
        query = query.filter(BlockAction.action == action)

    total = query.count()
    rows = (
        query.order_by(BlockAction.created_at.desc(), BlockAction.id.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
        .all()
    )
    return Page(
        items=[
            BlockOut(
                id=row.id,
                ip=row.ip,
                action=row.action,
                approved_by=row.approved_by,
                result=row.result,
                created_at=row.created_at,
            )
            for row in rows
        ],
        page=page,
        page_size=page_size,
        total=total,
    )


@router.post("/blocks/{ip}/unblock", response_model=UnblockResponse)
def unblock_ip(ip: str, payload: UnblockRequest, db: Session = Depends(get_db)):
    ioc = db.query(IOC).filter(IOC.value == ip).first()
    if ioc is None:
        raise HTTPException(
            status_code=404,
            detail={"error": {"code": "NOT_FOUND", "message": f"{ip} is not a known IoC."}},
        )
    if ioc.status != "blocked":
        raise HTTPException(
            status_code=409,
            detail={"error": {"code": "NOT_BLOCKED", "message": f"{ip} is not currently blocked."}},
        )

    adapter = get_adapter()
    try:
        result = adapter.unblock_ip(ip)
        succeeded = result.success
        platform_response = {
            "status": "unblocked" if succeeded else "failed",
            "message": result.message,
            "mock": adapter.name == "mock",
        }
    except Exception as exc:  # noqa: BLE001 - surface platform failures as 502
        succeeded = False
        platform_response = {"status": "failed", "error": str(exc), "mock": adapter.name == "mock"}

    db.add(
        BlockAction(
            ioc_id=ioc.id,
            ip=ip,
            action="unblock",
            approved_by=payload.requested_by,
            reason=payload.reason,
            platform_response=platform_response,
            result="success" if succeeded else "failed",
        )
    )

    if not succeeded:
        record_audit(db, payload.requested_by, "unblock_failed", "ioc", str(ioc.id), platform_response)
        db.commit()
        raise HTTPException(
            status_code=502,
            detail={
                "error": {
                    "code": "PLATFORM_ERROR",
                    "message": "Platform unblock call failed; IoC was left blocked.",
                }
            },
        )

    ioc.status = "unblocked"
    db.query(Alert).filter(Alert.ioc_id == ioc.id, Alert.status == "blocked").update(
        {Alert.status: "closed", Alert.resolved_at: ioc.updated_at},
        synchronize_session=False,
    )
    record_audit(db, payload.requested_by, "unblock", "ioc", str(ioc.id), {"ip": ip})
    db.commit()

    return UnblockResponse(ip=ip, action="unblocked")
