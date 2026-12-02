"""raw_items model."""

from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
)

from .base import Base, utcnow


class RawItem(Base):
    __tablename__ = "raw_items"
    __table_args__ = (UniqueConstraint("source_id", "content_hash", name="uq_raw_items_source_hash"),)

    id = Column(Integer, primary_key=True)
    source_id = Column(Integer, ForeignKey("sources.id"), nullable=False)
    external_id = Column(String, nullable=True)
    url = Column(String, nullable=True)
    content = Column(Text, nullable=False)
    content_hash = Column(String, nullable=False)
    fetched_at = Column(DateTime, nullable=False, default=utcnow)
    published_at = Column(DateTime, nullable=True)
    processed = Column(Boolean, nullable=False, default=False)
