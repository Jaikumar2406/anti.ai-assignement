"""Honeypot event ingestion, listing, matches and correlation endpoints."""

from datetime import UTC, datetime

from fastapi import APIRouter, Depends, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..adapters.base import PlatformAttack
from ..adapters.factory import get_adapter
from ..correlation.service import ingest_events, sync_and_correlate
from ..db import get_db
from ..models import IOC, Honeypot, HoneypotEvent
from ..models.base import utcnow
from ..schemas.common import Page
from ..schemas.honeypot import (
    CorrelateResponse,
    HoneypotEventOut,
    IngestRequest,
    IngestResponse,
    MatchOut,
)

router = APIRouter(tags=["honeypot"])


def _naive_utc(value: datetime | None) -> datetime:
    if value is None:
        return utcnow()
    if value.tzinfo is not None:
        return value.astimezone(UTC).replace(tzinfo=None)
    return value


def _honeypot_names(db: Session) -> dict[int, str]:
    return {honeypot.id: honeypot.external_id for honeypot in db.query(Honeypot).all()}


@router.post("/honeypot/events", response_model=IngestResponse, status_code=201)
def create_events(payload: IngestRequest, db: Session = Depends(get_db)):
    attacks = [
        PlatformAttack(
            attacker_ip=event.attacker_ip,
            honeypot_id=event.honeypot_id,
            port=event.port,
            protocol=event.protocol,
            attack_type=event.attack_type,
            payload_summary=event.payload_summary,
            occurred_at=_naive_utc(event.timestamp),
            external_id=event.external_id,
        )
        for event in payload.events
    ]
    result = ingest_events(db, attacks, adapter=get_adapter())
    db.commit()
    return IngestResponse(
        ingested=result.ingested,
        matched=result.matched,
        alerts_created=result.alerts_created,
        alert_ids=result.alert_ids,
    )


@router.get("/honeypot/events", response_model=Page[HoneypotEventOut])
def list_events(
    attacker_ip: str | None = None,
    honeypot_id: str | None = None,
    matched: bool | None = None,
    since: datetime | None = None,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=100),
    db: Session = Depends(get_db),
):
    query = db.query(HoneypotEvent)
    if attacker_ip:
        query = query.filter(HoneypotEvent.attacker_ip == attacker_ip)
    if honeypot_id:
        ids = select(Honeypot.id).where(Honeypot.external_id == honeypot_id)
        query = query.filter(HoneypotEvent.honeypot_id.in_(ids))
    if matched is True:
        query = query.filter(HoneypotEvent.matched_ioc_id.is_not(None))
    elif matched is False:
        query = query.filter(HoneypotEvent.matched_ioc_id.is_(None))
    if since is not None:
        query = query.filter(HoneypotEvent.occurred_at >= _naive_utc(since))

    total = query.count()
    rows = (
        query.order_by(HoneypotEvent.occurred_at.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
        .all()
    )
    names = _honeypot_names(db)
    return Page(
        items=[
            HoneypotEventOut(
                id=row.id,
                attacker_ip=row.attacker_ip,
                honeypot_id=names.get(row.honeypot_id),
                port=row.port,
                protocol=row.protocol,
                attack_type=row.attack_type,
                occurred_at=row.occurred_at,
                matched_ioc_id=row.matched_ioc_id,
            )
            for row in rows
        ],
        page=page,
        page_size=page_size,
        total=total,
    )


@router.get("/honeypot/matches", response_model=list[MatchOut])
def list_matches(db: Session = Depends(get_db)):
    events = (
        db.query(HoneypotEvent)
        .filter(HoneypotEvent.matched_ioc_id.is_not(None))
        .all()
    )
    names = _honeypot_names(db)
    grouped: dict[int, dict] = {}
    for event in events:
        group = grouped.setdefault(
            event.matched_ioc_id,
            {
                "hits": 0,
                "honeypots": set(),
                "ports": set(),
                "attack_types": set(),
                "last_hit": None,
            },
        )
        group["hits"] += 1
        if event.honeypot_id in names:
            group["honeypots"].add(names[event.honeypot_id])
        if event.port is not None:
            group["ports"].add(event.port)
        if event.attack_type:
            group["attack_types"].add(event.attack_type)
        if group["last_hit"] is None or event.occurred_at > group["last_hit"]:
            group["last_hit"] = event.occurred_at

    iocs = {
        ioc.id: ioc
        for ioc in db.query(IOC).filter(IOC.id.in_(grouped.keys())).all()
    }
    matches = [
        MatchOut(
            ioc_id=ioc_id,
            ip=iocs[ioc_id].value,
            confidence=iocs[ioc_id].confidence,
            hits=group["hits"],
            honeypots=sorted(group["honeypots"]),
            ports=sorted(group["ports"]),
            attack_types=sorted(group["attack_types"]),
            last_hit=group["last_hit"],
        )
        for ioc_id, group in grouped.items()
        if ioc_id in iocs
    ]
    return sorted(matches, key=lambda item: item.hits, reverse=True)


@router.post("/correlate/run", response_model=CorrelateResponse)
def run_correlation(db: Session = Depends(get_db)):
    result = sync_and_correlate(db)
    db.commit()
    return CorrelateResponse(**result)
