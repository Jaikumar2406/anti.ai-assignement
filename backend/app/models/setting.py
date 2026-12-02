"""settings model."""

from sqlalchemy import JSON, Column, DateTime, String

from .base import Base, utcnow


class Setting(Base):
    __tablename__ = "settings"

    key = Column(String, primary_key=True)
    value = Column(JSON, nullable=True)
    updated_at = Column(DateTime, nullable=False, default=utcnow, onupdate=utcnow)
