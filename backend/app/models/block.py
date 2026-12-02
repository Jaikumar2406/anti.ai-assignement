"""block_actions model."""

from sqlalchemy import JSON, Column, DateTime, ForeignKey, Integer, String

from .base import Base, utcnow


class BlockAction(Base):
    __tablename__ = "block_actions"

    id = Column(Integer, primary_key=True)
    alert_id = Column(Integer, ForeignKey("alerts.id"), nullable=True)
    ioc_id = Column(Integer, ForeignKey("iocs.id"), nullable=True)
    ip = Column(String, nullable=False)
    action = Column(String, nullable=False)
    approved_by = Column(String, nullable=True)
    reason = Column(String, nullable=True)
    platform_response = Column(JSON, nullable=True)
    result = Column(String, nullable=True)
    created_at = Column(DateTime, nullable=False, default=utcnow)
