"""SQLAlchemy declarative base and shared helpers."""

from datetime import UTC, datetime

from sqlalchemy.orm import declarative_base

Base = declarative_base()


def utcnow() -> datetime:
    """Naive UTC timestamp shared by all models."""
    return datetime.now(UTC).replace(tzinfo=None)
