"""honeypots and honeypot_events models."""

from sqlalchemy import JSON, Column, DateTime, ForeignKey, Index, Integer, String, Text

from .base import Base, utcnow


class Honeypot(Base):
    __tablename__ = "honeypots"

    id = Column(Integer, primary_key=True)
    external_id = Column(String, unique=True, nullable=False)
    name = Column(String, nullable=True)
    protected_ip = Column(String, nullable=True)
    config = Column(JSON, nullable=True)


class HoneypotEvent(Base):
    __tablename__ = "honeypot_events"
    __table_args__ = (
        Index("idx_he_ip", "attacker_ip"),
        Index("idx_he_time", "occurred_at"),
    )

    id = Column(Integer, primary_key=True)
    external_id = Column(String, nullable=True)
    honeypot_id = Column(Integer, ForeignKey("honeypots.id"), nullable=True)
    attacker_ip = Column(String, nullable=False)
    port = Column(Integer, nullable=True)
    protocol = Column(String, nullable=True)
    attack_type = Column(String, nullable=True)
    payload_summary = Column(Text, nullable=True)
    occurred_at = Column(DateTime, nullable=False)
    matched_ioc_id = Column(Integer, ForeignKey("iocs.id"), nullable=True)
    created_at = Column(DateTime, nullable=False, default=utcnow)
