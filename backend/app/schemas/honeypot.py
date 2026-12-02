"""Honeypot event and correlation schemas."""

from datetime import datetime

from pydantic import BaseModel


class AttackEventIn(BaseModel):
    attacker_ip: str
    honeypot_id: str | None = None
    port: int | None = None
    protocol: str | None = None
    attack_type: str | None = None
    payload_summary: str | None = None
    timestamp: datetime | None = None
    external_id: str | None = None


class IngestRequest(BaseModel):
    events: list[AttackEventIn]


class IngestResponse(BaseModel):
    ingested: int
    matched: int
    alerts_created: int
    alert_ids: list[int] = []


class HoneypotEventOut(BaseModel):
    id: int
    attacker_ip: str
    honeypot_id: str | None = None
    port: int | None = None
    protocol: str | None = None
    attack_type: str | None = None
    occurred_at: datetime
    matched_ioc_id: int | None = None


class MatchOut(BaseModel):
    ioc_id: int
    ip: str
    confidence: int
    hits: int
    honeypots: list[str] = []
    ports: list[int] = []
    attack_types: list[str] = []
    last_hit: datetime | None = None


class CorrelateResponse(BaseModel):
    events_processed: int
    matches: int
