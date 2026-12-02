"""Run enrichers for an IoC and cache results with a TTL."""

from datetime import datetime, timedelta

from sqlalchemy.orm import Session

from ..config import settings
from ..models import Enrichment
from ..models.base import utcnow
from .base import BaseEnricher, EnrichmentResult
from .registry import default_enrichers


def enrich_ioc(
    db: Session,
    ioc,
    *,
    enrichers: list[BaseEnricher] | None = None,
    ttl_hours: int | None = None,
    now: datetime | None = None,
) -> list[Enrichment]:
    """Enrich an IoC, reusing cached provider results until they expire."""
    now = now or utcnow()
    ttl_hours = settings.enrichment_ttl_hours if ttl_hours is None else ttl_hours
    expires_at = now + timedelta(hours=ttl_hours)
    rows: list[Enrichment] = []

    for enricher in enrichers if enrichers is not None else default_enrichers():
        if not enricher.enabled or not enricher.supports(ioc.type):
            continue

        cached = (
            db.query(Enrichment)
            .filter(
                Enrichment.ioc_id == ioc.id,
                Enrichment.provider == enricher.name,
                Enrichment.expires_at.is_not(None),
                Enrichment.expires_at > now,
            )
            .order_by(Enrichment.fetched_at.desc())
            .first()
        )
        if cached is not None:
            rows.append(cached)
            continue

        try:
            result = enricher.enrich(ioc)
        except Exception as exc:  # noqa: BLE001 - a provider failing must not break scoring
            result = EnrichmentResult(
                provider=enricher.name, verdict="unknown", raw={"error": str(exc)}
            )

        row = Enrichment(
            ioc_id=ioc.id,
            provider=result.provider,
            verdict=result.verdict,
            provider_score=result.score,
            raw=result.raw,
            fetched_at=result.fetched_at,
            expires_at=expires_at,
        )
        db.add(row)
        rows.append(row)

    db.flush()
    return rows
