"""STIX 2.1 export for confirmed indicators."""

import uuid
from datetime import datetime

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from ..db import get_db
from ..models import IOC
from ..models.base import utcnow

router = APIRouter(tags=["export"])

NAMESPACE = uuid.UUID("6f0f5c2e-1a45-4f0b-9c6e-7a2d9b8c1e33")
EXPORTED_STATUSES = ("flagged", "blocked")


def _iso(value: datetime | None) -> str:
    return (value or utcnow()).isoformat(timespec="seconds") + "Z"


def _pattern(ioc: IOC) -> str | None:
    value = ioc.value.replace("'", "\\'")
    if ioc.type == "ipv4":
        return f"[ipv4-addr:value = '{value}']"
    if ioc.type == "ipv6":
        return f"[ipv6-addr:value = '{value}']"
    if ioc.type == "domain":
        return f"[domain-name:value = '{value}']"
    if ioc.type == "url":
        return f"[url:value = '{value}']"
    hashes = {"md5": "MD5", "sha1": "SHA-1", "sha256": "SHA-256"}
    if ioc.type in hashes:
        return f"[file:hashes.'{hashes[ioc.type]}' = '{value}']"
    return None


@router.get("/export/stix")
def export_stix(db: Session = Depends(get_db)):
    iocs = (
        db.query(IOC)
        .filter(IOC.status.in_(EXPORTED_STATUSES))
        .order_by(IOC.id)
        .all()
    )

    objects = []
    for ioc in iocs:
        pattern = _pattern(ioc)
        if pattern is None:
            continue
        objects.append(
            {
                "type": "indicator",
                "spec_version": "2.1",
                "id": f"indicator--{uuid.uuid5(NAMESPACE, f'{ioc.type}:{ioc.value}')}",
                "created": _iso(ioc.first_seen),
                "modified": _iso(ioc.last_seen),
                "name": f"{ioc.threat_category} {ioc.value}",
                "description": (
                    f"DWIO confidence {ioc.confidence}/100; status {ioc.status}; "
                    f"actor {ioc.threat_actor or 'unknown'}."
                ),
                "pattern": pattern,
                "pattern_type": "stix",
                "valid_from": _iso(ioc.first_seen),
                "confidence": ioc.confidence,
                "labels": [ioc.threat_category] if ioc.threat_category else [],
                "x_dwio_status": ioc.status,
                "x_dwio_honeypot_hits": ioc.honeypot_hit_count,
            }
        )

    return {
        "type": "bundle",
        "id": f"bundle--{uuid.uuid4()}",
        "objects": objects,
    }
