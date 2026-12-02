"""Alert, block and allowlist schemas."""

from datetime import datetime

from pydantic import BaseModel

from .ioc import ScoreFactor


class AlertOut(BaseModel):
    id: int
    ioc_id: int
    type: str
    title: str | None = None
    severity: str | None = None
    confidence: int | None = None
    status: str
    ip: str | None = None
    created_at: datetime
    resolved_by: str | None = None
    resolved_at: datetime | None = None


class AlertDetail(AlertOut):
    ioc: dict
    sources: list[str] = []
    honeypot_hits: dict = {}
    score_breakdown: list[ScoreFactor] = []
    actions: list[str] = []


class AlertActionRequest(BaseModel):
    approved_by: str | None = None
    rejected_by: str | None = None
    added_by: str | None = None
    reason: str | None = None


class ApproveResponse(BaseModel):
    alert_id: int
    ip: str
    action: str
    approved_by: str | None = None
    time: datetime
    platform_response: dict | None = None


class ActionResult(BaseModel):
    alert_id: int
    ip: str
    action: str


class BlockOut(BaseModel):
    id: int
    ip: str
    action: str
    approved_by: str | None = None
    result: str | None = None
    created_at: datetime


class UnblockRequest(BaseModel):
    requested_by: str | None = None
    reason: str | None = None


class UnblockResponse(BaseModel):
    ip: str
    action: str


class AllowlistOut(BaseModel):
    id: int
    cidr: str
    reason: str | None = None
    origin: str
    created_by: str | None = None
    created_at: datetime


class AllowlistCreate(BaseModel):
    cidr: str
    reason: str | None = None
    created_by: str | None = None
