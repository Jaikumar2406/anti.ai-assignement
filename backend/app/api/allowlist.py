"""Allowlist management endpoints."""

import ipaddress

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from ..audit import record_audit
from ..db import get_db
from ..models import IOC, AllowlistEntry
from ..schemas.alert import AllowlistCreate, AllowlistOut
from ..scoring.service import score_ioc

router = APIRouter(tags=["allowlist"])


def _invalid(message: str) -> HTTPException:
    return HTTPException(
        status_code=400,
        detail={"error": {"code": "INVALID_CIDR", "message": message}},
    )


@router.get("/allowlist", response_model=list[AllowlistOut])
def list_allowlist(db: Session = Depends(get_db)):
    return db.query(AllowlistEntry).order_by(AllowlistEntry.created_at.desc()).all()


@router.post("/allowlist", response_model=AllowlistOut, status_code=201)
def add_allowlist_entry(payload: AllowlistCreate, db: Session = Depends(get_db)):
    try:
        network = ipaddress.ip_network(payload.cidr, strict=False)
    except ValueError as exc:
        raise _invalid(f"'{payload.cidr}' is not a valid IP or CIDR.") from exc

    cidr = str(network)
    if db.query(AllowlistEntry).filter_by(cidr=cidr).first() is not None:
        raise HTTPException(
            status_code=409,
            detail={"error": {"code": "ALREADY_ALLOWLISTED", "message": f"{cidr} is already allowlisted."}},
        )

    entry = AllowlistEntry(
        cidr=cidr,
        reason=payload.reason,
        origin="user",
        created_by=payload.created_by,
    )
    db.add(entry)
    db.flush()

    for ioc in db.query(IOC).filter(IOC.type.in_(("ipv4", "ipv6"))).all():
        try:
            if ipaddress.ip_address(ioc.value) in network:
                score_ioc(db, ioc)
        except ValueError:
            continue

    record_audit(db, payload.created_by, "allowlist_add", "allowlist", str(entry.id), {"cidr": cidr})
    db.commit()
    db.refresh(entry)
    return entry


@router.delete("/allowlist/{entry_id}")
def delete_allowlist_entry(entry_id: int, db: Session = Depends(get_db)):
    entry = db.get(AllowlistEntry, entry_id)
    if entry is None:
        raise HTTPException(
            status_code=404,
            detail={"error": {"code": "NOT_FOUND", "message": "Allowlist entry not found."}},
        )
    if entry.origin == "protected_asset":
        raise HTTPException(
            status_code=403,
            detail={
                "error": {
                    "code": "PROTECTED_ASSET",
                    "message": "Protected-asset allowlist entries cannot be removed.",
                }
            },
        )

    record_audit(db, None, "allowlist_remove", "allowlist", str(entry.id), {"cidr": entry.cidr})
    db.delete(entry)
    db.commit()
    return {"deleted": True}
