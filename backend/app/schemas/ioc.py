"""IoC request/response schemas."""

from datetime import datetime

from pydantic import BaseModel


class ExtractedIOC(BaseModel):
    type: str
    value: str
    port: int | None = None
    threat_category: str | None = None
    threat_actor: str | None = None
    technique: str | None = None
    context: str | None = None


class DiscardedIndicator(BaseModel):
    value: str
    reason: str


class ExtractRequest(BaseModel):
    text: str
    save: bool = False
    use_llm: bool = False


class ExtractResponse(BaseModel):
    iocs: list[ExtractedIOC]
    discarded: list[DiscardedIndicator]


class ScoreFactor(BaseModel):
    factor: str
    points: int


class IOCSummary(BaseModel):
    id: int
    type: str
    value: str
    threat_category: str
    threat_actor: str | None = None
    confidence: int
    severity: str
    status: str
    source_count: int
    honeypot_hit_count: int
    first_seen: datetime | None = None
    last_seen: datetime | None = None


class SightingOut(BaseModel):
    source: str
    seen_at: datetime | None = None
    context: str | None = None


class EnrichmentOut(BaseModel):
    provider: str
    verdict: str
    provider_score: int | None = None
    fetched_at: datetime | None = None


class IOCDetail(IOCSummary):
    technique: str | None = None
    context: str | None = None
    port: int | None = None
    score_breakdown: list[ScoreFactor] = []
    sightings: list[SightingOut] = []
    enrichments: list[EnrichmentOut] = []
    geo: dict | None = None


class CheckResponse(BaseModel):
    ip: str
    known: bool
    allowlisted: bool
    confidence: int
    severity: str
    status: str | None = None
    verdict: str
    reasons: list[str] = []
