"""allowlist model."""

from sqlalchemy import Column, DateTime, Integer, String

from .base import Base, utcnow


class AllowlistEntry(Base):
    __tablename__ = "allowlist"

    id = Column(Integer, primary_key=True)
    cidr = Column(String, unique=True, nullable=False)
    reason = Column(String, nullable=True)
    origin = Column(String, nullable=False, default="user")
    created_by = Column(String, nullable=True)
    created_at = Column(DateTime, nullable=False, default=utcnow)
