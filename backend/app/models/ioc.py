"""iocs and ioc_sightings models."""

from sqlalchemy import JSON, Column, DateTime, ForeignKey, Integer, String, Text, UniqueConstraint

from .base import Base, utcnow


class IOC(Base):
    __tablename__ = "iocs"
    __table_args__ = (UniqueConstraint("type", "value", name="uq_iocs_type_value"),)

    id = Column(Integer, primary_key=True)
    type = Column(String, nullable=False)
    value = Column(String, nullable=False)
    threat_category = Column(String, nullable=False, default="unknown")
    threat_actor = Column(String, nullable=True)
    technique = Column(String, nullable=True)
    context = Column(Text, nullable=True)
    port = Column(Integer, nullable=True)
    first_seen = Column(DateTime, nullable=True)
    last_seen = Column(DateTime, nullable=True)
    source_count = Column(Integer, nullable=False, default=1)
    honeypot_hit_count = Column(Integer, nullable=False, default=0)
    confidence = Column(Integer, nullable=False, default=0)
    severity = Column(String, nullable=False, default="low")
    status = Column(String, nullable=False, default="new")
    score_breakdown = Column(JSON, nullable=True, default=list)
    country = Column(String, nullable=True)
    asn = Column(String, nullable=True)
    org = Column(String, nullable=True)
    created_at = Column(DateTime, nullable=False, default=utcnow)
    updated_at = Column(DateTime, nullable=False, default=utcnow, onupdate=utcnow)


class IOCSighting(Base):
    __tablename__ = "ioc_sightings"
    __table_args__ = (
        UniqueConstraint("ioc_id", "source_id", "raw_item_id", name="uq_ioc_sighting"),
    )

    id = Column(Integer, primary_key=True)
    ioc_id = Column(Integer, ForeignKey("iocs.id"), nullable=False)
    source_id = Column(Integer, ForeignKey("sources.id"), nullable=False)
    raw_item_id = Column(Integer, ForeignKey("raw_items.id"), nullable=False)
    seen_at = Column(DateTime, nullable=False, default=utcnow)
    source_confidence = Column(Integer, nullable=True)
    context = Column(Text, nullable=True)
