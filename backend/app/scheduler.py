"""Background jobs: collect feeds, sync honeypot telemetry, enrich and rescore."""

import logging

from apscheduler.schedulers.background import BackgroundScheduler

from .collectors.runner import run_collectors
from .config import settings
from .correlation.service import sync_and_correlate
from .db import SessionLocal
from .enrichment.service import enrich_ioc
from .models import IOC
from .scoring.service import score_ioc

logger = logging.getLogger(__name__)

_scheduler: BackgroundScheduler | None = None


def collect_job() -> None:
    db = SessionLocal()
    try:
        run_ids = run_collectors(db)
        logger.info("collect job finished runs=%s", run_ids)
    except Exception:
        logger.exception("collect job failed")
    finally:
        db.close()


def correlate_job() -> None:
    db = SessionLocal()
    try:
        result = sync_and_correlate(db)
        db.commit()
        logger.info(
            "correlate job finished events=%s matches=%s",
            result["events_processed"],
            result["matches"],
        )
    except Exception:
        db.rollback()
        logger.exception("correlate job failed")
    finally:
        db.close()


def enrich_rescore_job() -> None:
    db = SessionLocal()
    try:
        iocs = (
            db.query(IOC)
            .filter(IOC.status.in_(("stored", "watch", "flagged")))
            .order_by(IOC.confidence.desc(), IOC.id.desc())
            .limit(250)
            .all()
        )
        for ioc in iocs:
            try:
                enrich_ioc(db, ioc)
                score_ioc(db, ioc)
            except Exception:
                logger.exception("enrich/rescore failed for ioc %s", ioc.id)
        db.commit()
        logger.info("enrich/rescore job finished iocs=%s", len(iocs))
    except Exception:
        db.rollback()
        logger.exception("enrich/rescore job failed")
    finally:
        db.close()


def start_scheduler() -> BackgroundScheduler | None:
    global _scheduler
    if _scheduler is not None:
        return _scheduler

    sched = BackgroundScheduler(
        timezone="UTC",
        job_defaults={"coalesce": True, "max_instances": 1, "misfire_grace_time": 60},
    )
    sched.add_job(collect_job, "interval", minutes=settings.collect_interval, id="collect")
    sched.add_job(correlate_job, "interval", minutes=settings.correlate_interval, id="correlate")
    sched.add_job(enrich_rescore_job, "interval", minutes=settings.rescore_interval, id="rescore")
    sched.start()
    _scheduler = sched
    logger.info(
        "scheduler started: collect=%smin correlate=%smin rescore=%smin",
        settings.collect_interval,
        settings.correlate_interval,
        settings.rescore_interval,
    )
    return _scheduler


def shutdown_scheduler() -> None:
    global _scheduler
    if _scheduler is not None and _scheduler.running:
        _scheduler.shutdown(wait=False)
        logger.info("scheduler stopped")
    _scheduler = None
