"""Create or refresh the single open alert for an IoC."""

import logging

from sqlalchemy.orm import Session

from ..adapters.base import PlatformAdapter
from ..models import IOC, Alert, Honeypot, HoneypotEvent, IOCSighting, Source
from ..models.base import utcnow

logger = logging.getLogger(__name__)

OPEN_STATUSES = ("open", "pending_approval")


def _match_context(db: Session, value: str) -> dict:
    events = db.query(HoneypotEvent).filter(HoneypotEvent.attacker_ip == value).all()
    honeypot_names = {
        honeypot.id: honeypot.external_id for honeypot in db.query(Honeypot).all()
    }
    honeypots = sorted(
        {honeypot_names.get(event.honeypot_id) for event in events if event.honeypot_id}
        - {None}
    )
    return {
        "total": len(events),
        "honeypots": honeypots,
        "ports": sorted({event.port for event in events if event.port is not None}),
        "attack_types": sorted({event.attack_type for event in events if event.attack_type}),
    }


def _source_names(db: Session, ioc_id: int) -> list[str]:
    rows = (
        db.query(Source.name)
        .join(IOCSighting, IOCSighting.source_id == Source.id)
        .filter(IOCSighting.ioc_id == ioc_id)
        .distinct()
        .all()
    )
    return sorted(name for (name,) in rows)


def upsert_alert(
    db: Session,
    ioc: IOC,
    *,
    alert_type: str = "honeypot_match",
    adapter: PlatformAdapter | None = None,
    now=None,
) -> tuple[Alert | None, bool]:
    """Return (alert, created). Allowlisted IoCs never raise alerts."""
    if ioc.status == "allowlisted":
        return None, False

    now = now or utcnow()
    hits = _match_context(db, ioc.value)
    title = f"{ioc.threat_actor or ioc.threat_category} {ioc.value} matched honeypot activity"
    status = "pending_approval" if ioc.status == "flagged" else "open"

    alert = (
        db.query(Alert)
        .filter(Alert.ioc_id == ioc.id, Alert.status.in_(OPEN_STATUSES))
        .order_by(Alert.id.desc())
        .first()
    )
    created = alert is None
    if alert is None:
        alert = Alert(ioc_id=ioc.id, type=alert_type, status="open", created_at=now)
        db.add(alert)

    alert.title = title
    alert.severity = ioc.severity
    alert.confidence = ioc.confidence
    alert.summary = {
        "sources": _source_names(db, ioc.id),
        "honeypot_hits": hits,
        "score_breakdown": ioc.score_breakdown or [],
    }
    if status == "pending_approval" or alert.status not in OPEN_STATUSES:
        alert.status = status

    db.flush()

    if adapter is not None:
        try:
            adapter.push_alert(alert)
            alert.pushed_to_platform = True
        except Exception:
            logger.exception("Failed to push alert %s to platform", alert.id)

    db.flush()
    return alert, created
