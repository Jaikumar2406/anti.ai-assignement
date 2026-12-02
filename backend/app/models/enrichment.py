"""enrichments model."""

from sqlalchemy import JSON, Column, DateTime, ForeignKey, Index, Integer, String

from .base import Base, utcnow


class Enrichment(Base):
    __tablename__ = "enrichments"
    __table_args__ = (Index("idx_enr_ioc_provider", "ioc_id", "provider"),)

    id = Column(Integer, primary_key=True)
    ioc_id = Column(Integer, ForeignKey("iocs.id"), nullable=False)
    provider = Column(String, nullable=False)
    verdict = Column(String, nullable=False)
    provider_score = Column(Integer, nullable=True)
    raw = Column(JSON, nullable=True)
    fetched_at = Column(DateTime, nullable=False, default=utcnow)
    expires_at = Column(DateTime, nullable=True)
