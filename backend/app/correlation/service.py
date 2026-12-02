"""Ingest honeypot attacks, link them to IoCs, re-score and raise alerts."""

from dataclasses import dataclass, field

from sqlalchemy import func
from sqlalchemy.orm import Session

from ..adapters.base import PlatformAdapter, PlatformAttack
from ..adapters.factory import get_adapter
from ..alerts.service import upsert_alert
from ..models import IOC, Alert, Honeypot, HoneypotEvent
from ..scoring.service import score_ioc


@dataclass
class IngestResult:
    ingested: int = 0
    matched: int = 0
    alerts_created: int = 0
    alert_ids: list[int] = field(default_factory=list)


def _find_ioc(db: Session, value: str) -> IOC | None:
    return (
        db.query(IOC)
        .filter(IOC.value == value, IOC.type.in_(("ipv4", "ipv6")))
        .first()
    )


def _honeypot_for(db: Session, external_id: str | None) -> Honeypot | None:
    if not external_id:
        return None
    honeypot = db.query(Honeypot).filter_by(external_id=external_id).one_or_none()
    if honeypot is None:
        honeypot = Honeypot(external_id=external_id, name=external_id)
        db.add(honeypot)
        db.flush()
    return honeypot


def correlate_ioc(
    db: Session,
    ioc: IOC,
    *,
    adapter: PlatformAdapter | None = None,
    now=None,
) -> tuple[Alert | None, bool]:
    """Link any newly matched events, recompute the score and upsert the alert."""
    db.query(HoneypotEvent).filter(
        HoneypotEvent.attacker_ip == ioc.value,
        HoneypotEvent.matched_ioc_id.is_(None),
    ).update({HoneypotEvent.matched_ioc_id: ioc.id}, synchronize_session=False)
    db.flush()

    score_ioc(db, ioc, now=now)
    return upsert_alert(db, ioc, adapter=adapter, now=now)


def ingest_events(
    db: Session,
    events: list[PlatformAttack],
    *,
    adapter: PlatformAdapter | None = None,
    now=None,
) -> IngestResult:
    result = IngestResult()
    touched: list[IOC] = []

    for event in events:
        if event.external_id:
            exists = (
                db.query(HoneypotEvent.id)
                .filter(HoneypotEvent.external_id == event.external_id)
                .first()
            )
            if exists:
                continue

        honeypot = _honeypot_for(db, event.honeypot_id)
        ioc = _find_ioc(db, event.attacker_ip)
        db.add(
            HoneypotEvent(
                external_id=event.external_id,
                honeypot_id=honeypot.id if honeypot else None,
                attacker_ip=event.attacker_ip,
                port=event.port,
                protocol=event.protocol,
                attack_type=event.attack_type,
                payload_summary=event.payload_summary,
                occurred_at=event.occurred_at,
                matched_ioc_id=ioc.id if ioc else None,
            )
        )
        result.ingested += 1
        if ioc is not None:
            result.matched += 1
            touched.append(ioc)

    db.flush()

    seen: set[int] = set()
    for ioc in touched:
        if ioc.id in seen:
            continue
        seen.add(ioc.id)
        alert, created = correlate_ioc(db, ioc, adapter=adapter, now=now)
        if alert is not None and created:
            result.alerts_created += 1
            result.alert_ids.append(alert.id)

    db.flush()
    return result


def sync_and_correlate(
    db: Session,
    *,
    adapter: PlatformAdapter | None = None,
    since=None,
) -> dict[str, int]:
    adapter = adapter or get_adapter()
    if since is None:
        since = db.query(func.max(HoneypotEvent.occurred_at)).scalar()

    attacks = adapter.get_attacks(since)
    result = ingest_events(db, attacks, adapter=adapter)
    return {"events_processed": len(attacks), "matches": result.matched}
