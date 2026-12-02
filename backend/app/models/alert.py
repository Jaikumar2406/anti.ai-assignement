"""alerts model."""

from sqlalchemy import JSON, Boolean, Column, DateTime, ForeignKey, Index, Integer, String

from .base import Base, utcnow


class Alert(Base):
    __tablename__ = "alerts"
    __table_args__ = (Index("idx_alerts_status", "status"),)

    id = Column(Integer, primary_key=True)
    ioc_id = Column(Integer, ForeignKey("iocs.id"), nullable=False)
    type = Column(String, nullable=False)
    title = Column(String, nullable=True)
    severity = Column(String, nullable=True)
    confidence = Column(Integer, nullable=True)
    status = Column(String, nullable=False, default="open")
    summary = Column(JSON, nullable=True)
    pushed_to_platform = Column(Boolean, nullable=False, default=False)
    created_at = Column(DateTime, nullable=False, default=utcnow)
    updated_at = Column(DateTime, nullable=False, default=utcnow, onupdate=utcnow)
    resolved_by = Column(String, nullable=True)
    resolved_at = Column(DateTime, nullable=True)
