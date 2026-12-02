"""Source request/response schemas."""

from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field


class SourceOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    type: str
    reliability: float
    enabled: bool
    interval_minutes: int
    last_run_at: datetime | None = None


class SourceUpdate(BaseModel):
    enabled: bool | None = None
    reliability: float | None = Field(default=None, ge=0.0, le=1.0)
    interval_minutes: int | None = Field(default=None, ge=1)


class CollectRequest(BaseModel):
    sources: list[str] | None = None


class CollectRunResponse(BaseModel):
    run_ids: list[int]
    status: str


class CollectRunOut(BaseModel):
    id: int
    source: str
    status: str
    items_fetched: int
    iocs_new: int
    started_at: datetime
    finished_at: datetime | None = None
    error: str | None = None
