"""score_history model."""

from sqlalchemy import JSON, Column, DateTime, ForeignKey, Integer, String

from .base import Base, utcnow


class ScoreHistory(Base):
    __tablename__ = "score_history"

    id = Column(Integer, primary_key=True)
    ioc_id = Column(Integer, ForeignKey("iocs.id"), nullable=False)
    confidence = Column(Integer, nullable=True)
    severity = Column(String, nullable=True)
    breakdown = Column(JSON, nullable=True)
    computed_at = Column(DateTime, nullable=False, default=utcnow)
