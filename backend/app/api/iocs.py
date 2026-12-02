"""IoC endpoints: extraction preview, explorer, detail, rescore and IP check."""

import hashlib
import ipaddress

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..db import get_db
from ..enrichment.service import enrich_ioc
from ..extraction.extractor import extract
from ..extraction.normalizer import normalize
from ..models import IOC, Enrichment, IOCSighting, RawItem, Source
from ..models.base import utcnow
from ..schemas.common import Page
from ..schemas.ioc import (
    CheckResponse,
    DiscardedIndicator,
    EnrichmentOut,
    ExtractedIOC,
    ExtractRequest,
    ExtractResponse,
    IOCDetail,
    IOCSummary,
    ScoreFactor,
    SightingOut,
)
from ..scoring.allowlist import is_allowlisted
from ..scoring.service import load_config, score_ioc

router = APIRouter(tags=["iocs"])


def _not_found() -> HTTPException:
    return HTTPException(
        status_code=404,
        detail={"error": {"code": "NOT_FOUND", "message": "IoC not found."}},
    )


def _summary(ioc: IOC) -> IOCSummary:
    return IOCSummary(
        id=ioc.id,
        type=ioc.type,
        value=ioc.value,
        threat_category=ioc.threat_category,
        threat_actor=ioc.threat_actor,
        confidence=ioc.confidence,
        severity=ioc.severity,
        status=ioc.status,
        source_count=ioc.source_count,
        honeypot_hit_count=ioc.honeypot_hit_count,
        first_seen=ioc.first_seen,
        last_seen=ioc.last_seen,
    )


def _detail(db: Session, ioc: IOC) -> IOCDetail:
    sightings = (
        db.query(IOCSighting, Source.name)
        .join(Source, Source.id == IOCSighting.source_id)
        .filter(IOCSighting.ioc_id == ioc.id)
        .order_by(IOCSighting.seen_at.desc())
        .all()
    )
    enrichments = (
        db.query(Enrichment)
        .filter(Enrichment.ioc_id == ioc.id)
        .order_by(Enrichment.fetched_at.desc(), Enrichment.id.desc())
        .all()
    )
    geo = None
    if ioc.country or ioc.asn or ioc.org:
        geo = {"country": ioc.country, "asn": ioc.asn, "org": ioc.org}

    return IOCDetail(
        **_summary(ioc).model_dump(),
        technique=ioc.technique,
        context=ioc.context,
        port=ioc.port,
        score_breakdown=[ScoreFactor(**item) for item in (ioc.score_breakdown or [])],
        sightings=[
            SightingOut(source=name, seen_at=sighting.seen_at, context=sighting.context)
            for sighting, name in sightings
        ],
        enrichments=[
            EnrichmentOut(
                provider=row.provider,
                verdict=row.verdict,
                provider_score=row.provider_score,
                fetched_at=row.fetched_at,
            )
            for row in enrichments
        ],
        geo=geo,
    )


@router.get("/iocs", response_model=Page[IOCSummary])
def list_iocs(
    ioc_type: str | None = Query(default=None, alias="type"),
    status: str | None = None,
    severity: str | None = None,
    min_confidence: int | None = Query(default=None, ge=0, le=100),
    source: str | None = None,
    q: str | None = None,
    sort: str = "confidence",
    order: str = "desc",
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=100),
    db: Session = Depends(get_db),
):
    query = db.query(IOC)
    if ioc_type:
        query = query.filter(IOC.type == ioc_type)
    if status:
        query = query.filter(IOC.status == status)
    if severity:
        query = query.filter(IOC.severity == severity)
    if min_confidence is not None:
        query = query.filter(IOC.confidence >= min_confidence)
    if q:
        query = query.filter(IOC.value.ilike(f"%{q}%"))
    if source:
        source_ids = (
            select(IOCSighting.ioc_id)
            .join(Source, Source.id == IOCSighting.source_id)
            .where(Source.name == source)
        )
        query = query.filter(IOC.id.in_(source_ids))

    sort_columns = {"confidence": IOC.confidence, "last_seen": IOC.last_seen}
    column = sort_columns.get(sort)
    if column is None:
        raise HTTPException(
            status_code=400,
            detail={
                "error": {
                    "code": "INVALID_SORT",
                    "message": "sort must be 'confidence' or 'last_seen'.",
                }
            },
        )

    total = query.count()
    sort_order = column.asc() if order.lower() == "asc" else column.desc()
    rows = (
        query.order_by(sort_order, IOC.id.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
        .all()
    )
    return Page(
        items=[_summary(row) for row in rows],
        page=page,
        page_size=page_size,
        total=total,
    )


@router.get("/iocs/{ioc_id}", response_model=IOCDetail)
def get_ioc(ioc_id: int, db: Session = Depends(get_db)):
    ioc = db.get(IOC, ioc_id)
    if ioc is None:
        raise _not_found()
    return _detail(db, ioc)


@router.post("/iocs/{ioc_id}/rescore", response_model=IOCDetail)
def rescore_ioc(ioc_id: int, db: Session = Depends(get_db)):
    ioc = db.get(IOC, ioc_id)
    if ioc is None:
        raise _not_found()
    enrich_ioc(db, ioc)
    score_ioc(db, ioc)
    db.commit()
    db.refresh(ioc)
    return _detail(db, ioc)


@router.get("/check/{ip}", response_model=CheckResponse)
def check_ip(ip: str, db: Session = Depends(get_db)):
    try:
        ipaddress.ip_address(ip)
    except ValueError as exc:
        raise HTTPException(
            status_code=400,
            detail={"error": {"code": "INVALID_IP", "message": f"'{ip}' is not a valid IP."}},
        ) from exc

    ioc = db.query(IOC).filter(IOC.value == ip, IOC.type.in_(("ipv4", "ipv6"))).first()
    allowlisted = is_allowlisted(db, ip)

    if allowlisted:
        reasons = ["IP is allowlisted or a protected asset"]
        if ioc is not None:
            score_ioc(db, ioc)
            db.commit()
            db.refresh(ioc)
            reasons.extend(
                f"{item['factor']}: {item['points']:+d}"
                for item in (ioc.score_breakdown or [])
            )
        return CheckResponse(
            ip=ip,
            known=ioc is not None,
            allowlisted=True,
            confidence=0,
            severity="low",
            status="allowlisted" if ioc is not None else None,
            verdict="safe",
            reasons=reasons,
        )

    if ioc is None:
        return CheckResponse(
            ip=ip,
            known=False,
            allowlisted=False,
            confidence=0,
            severity="low",
            status=None,
            verdict="unknown",
            reasons=["No matching indicator in DWIO"],
        )

    config = load_config(db)
    enrich_ioc(db, ioc)
    result = score_ioc(db, ioc, config=config)
    db.commit()
    db.refresh(ioc)

    if result.score >= config.flag_threshold:
        verdict = "likely_malicious"
    elif result.score >= config.watch_threshold:
        verdict = "suspicious"
    else:
        verdict = "low_risk"

    reasons = [f"Score {result.score}/100 ({result.status})"]
    if ioc.threat_category:
        reasons.append(f"Category: {ioc.threat_category}")
    reasons.extend(f"{item['factor']}: {item['points']:+d}" for item in result.breakdown)
    return CheckResponse(
        ip=ip,
        known=True,
        allowlisted=False,
        confidence=result.score,
        severity=result.severity,
        status=ioc.status,
        verdict=verdict,
        reasons=reasons,
    )


@router.post("/extract", response_model=ExtractResponse)
def extract_text(payload: ExtractRequest, db: Session = Depends(get_db)):
    extraction = extract(payload.text)

    if payload.save and extraction.indicators:
        source = db.query(Source).filter_by(name="sim_forum").one_or_none()
        if source is None:
            source = Source(name="sim_forum", type="forum", reliability=0.4, enabled=True)
            db.add(source)
            db.flush()

        digest = hashlib.sha256(payload.text.encode("utf-8")).hexdigest()
        raw_item = (
            db.query(RawItem)
            .filter(RawItem.source_id == source.id, RawItem.content_hash == digest)
            .one_or_none()
        )
        if raw_item is None:
            raw_item = RawItem(
                source_id=source.id,
                content=payload.text,
                content_hash=digest,
                fetched_at=utcnow(),
                processed=True,
            )
            db.add(raw_item)
            db.flush()

        normalized = normalize(db, extraction.indicators, source.id, raw_item.id)
        for ioc_id in sorted(normalized.ioc_ids):
            ioc = db.get(IOC, ioc_id)
            if ioc is not None:
                score_ioc(db, ioc)
        db.commit()

    return ExtractResponse(
        iocs=[
            ExtractedIOC(
                type=item.type,
                value=item.value,
                port=item.port,
                threat_category=item.threat_category,
                threat_actor=item.threat_actor,
                technique=item.technique,
                context=item.context,
            )
            for item in extraction.indicators
        ],
        discarded=[
            DiscardedIndicator(value=item.value, reason=item.reason)
            for item in extraction.discarded
        ],
    )
