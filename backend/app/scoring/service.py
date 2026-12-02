"""Persisted scoring: gather evidence from the DB, score an IoC and record history."""

from dataclasses import dataclass, field
from datetime import datetime

from sqlalchemy import func
from sqlalchemy.orm import Session

from ..config import settings
from ..models import IOC, Enrichment, HoneypotEvent, IOCSighting, ScoreHistory, Setting, Source
from ..models.base import utcnow
from .allowlist import is_allowlisted
from .engine import DEFAULT_WEIGHTS, ScoreInput, ScoreResult, compute_score

TERMINAL_STATUSES = ("blocked", "pending_approval", "rejected", "allowlisted")


@dataclass
class ScoringConfig:
    weights: dict = field(default_factory=lambda: dict(DEFAULT_WEIGHTS))
    flag_threshold: int = 70
    watch_threshold: int = 40


def load_config(db: Session) -> ScoringConfig:
    config = ScoringConfig(
        weights=dict(DEFAULT_WEIGHTS),
        flag_threshold=settings.flag_threshold,
        watch_threshold=settings.watch_threshold,
    )

    row = db.get(Setting, "weights")
    if row is not None and isinstance(row.value, dict):
        config.weights.update(row.value)

    for key in ("flag_threshold", "watch_threshold"):
        row = db.get(Setting, key)
        if row is not None and isinstance(row.value, int):
            setattr(config, key, row.value)

    return config


def _sources(db: Session, ioc_id: int) -> list[tuple[str, float]]:
    rows = (
        db.query(Source.name, Source.reliability)
        .join(IOCSighting, IOCSighting.source_id == Source.id)
        .filter(IOCSighting.ioc_id == ioc_id)
        .distinct()
        .all()
    )
    return [(name, float(reliability)) for name, reliability in rows]


def _latest_enrichments(db: Session, ioc_id: int) -> list[Enrichment]:
    rows = (
        db.query(Enrichment)
        .filter(Enrichment.ioc_id == ioc_id)
        .order_by(Enrichment.fetched_at.desc(), Enrichment.id.desc())
        .all()
    )
    latest: dict[str, Enrichment] = {}
    for row in rows:
        latest.setdefault(row.provider, row)
    return list(latest.values())


def _honeypot_stats(db: Session, value: str) -> tuple[int, int]:
    query = db.query(HoneypotEvent).filter(HoneypotEvent.attacker_ip == value)
    hits = query.count()
    distinct_honeypots = (
        db.query(func.count(func.distinct(HoneypotEvent.honeypot_id)))
        .filter(HoneypotEvent.attacker_ip == value)
        .scalar()
        or 0
    )
    return hits, int(distinct_honeypots)


def _apply_geo(ioc: IOC, enrichments: list[Enrichment]) -> None:
    for row in enrichments:
        if row.provider != "abuseipdb" or not isinstance(row.raw, dict):
            continue
        ioc.country = row.raw.get("countryCode") or ioc.country
        ioc.org = row.raw.get("isp") or ioc.org
        ioc.asn = row.raw.get("asn") or ioc.asn


def score_ioc(
    db: Session,
    ioc: IOC,
    *,
    config: ScoringConfig | None = None,
    now: datetime | None = None,
    persist: bool = True,
) -> ScoreResult:
    config = config or load_config(db)
    now = now or utcnow()

    enrichments = _latest_enrichments(db, ioc.id)
    hits, honeypot_count = _honeypot_stats(db, ioc.value)
    evidence = ScoreInput(
        category=ioc.threat_category or "unknown",
        sources=_sources(db, ioc.id),
        enrichments=[
            {
                "provider": row.provider,
                "verdict": row.verdict,
                "provider_score": row.provider_score,
            }
            for row in enrichments
        ],
        honeypot_hit_count=hits,
        honeypot_count=honeypot_count,
        last_seen=ioc.last_seen,
        allowlisted=is_allowlisted(db, ioc.value),
    )
    result = compute_score(
        evidence,
        weights=config.weights,
        flag_threshold=config.flag_threshold,
        watch_threshold=config.watch_threshold,
        now=now,
    )

    if persist:
        ioc.confidence = result.score
        ioc.severity = result.severity
        if ioc.status not in TERMINAL_STATUSES:
            ioc.status = result.status
        ioc.score_breakdown = result.breakdown
        ioc.honeypot_hit_count = hits
        _apply_geo(ioc, enrichments)
        db.add(
            ScoreHistory(
                ioc_id=ioc.id,
                confidence=result.score,
                severity=result.severity,
                breakdown=result.breakdown,
                computed_at=now,
            )
        )
        db.flush()

    return result
