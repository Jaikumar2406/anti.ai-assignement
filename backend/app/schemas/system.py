"""Stats and settings schemas."""

from datetime import datetime

from pydantic import BaseModel, Field


class StatsResponse(BaseModel):
    iocs_total: int
    iocs_by_status: dict[str, int] = {}
    alerts_open: int
    honeypot_matches_24h: int
    blocks_total: int
    last_collection_at: datetime | None = None


class SettingsOut(BaseModel):
    flag_threshold: int
    watch_threshold: int
    auto_block_enabled: bool
    weights: dict[str, int]


class SettingsUpdate(BaseModel):
    flag_threshold: int | None = Field(default=None, ge=0, le=100)
    watch_threshold: int | None = Field(default=None, ge=0, le=100)
    auto_block_enabled: bool | None = None
    weights: dict[str, int] | None = None
