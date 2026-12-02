"""Pure, deterministic scoring: weighted evidence -> confidence, severity, status."""

from dataclasses import dataclass, field
from datetime import datetime, timedelta

from ..models.base import utcnow

DEFAULT_WEIGHTS = {
    "source_mention": 20,
    "source_mention_max": 40,
    "corroboration": 5,
    "corroboration_max": 15,
    "enrichment_malicious": 20,
    "enrichment_max": 40,
    "provider_clean_penalty": 20,
    "honeypot_hit": 30,
    "honeypot_extra": 10,
    "stale_penalty": 10,
}


@dataclass
class ScoreInput:
    category: str = "unknown"
    sources: list[tuple[str, float]] = field(default_factory=list)
    enrichments: list[dict] = field(default_factory=list)
    honeypot_hit_count: int = 0
    honeypot_count: int = 0
    last_seen: datetime | None = None
    allowlisted: bool = False


@dataclass
class ScoreResult:
    score: int
    severity: str
    status: str
    breakdown: list[dict]


def _severity(category: str, score: int) -> str:
    if category in ("ransomware", "c2", "botnet"):
        if score >= 90:
            return "critical"
        if score >= 70:
            return "high"
        if score >= 40:
            return "medium"
        return "low"
    if category in ("scanner", "bruteforce"):
        return "medium" if score >= 40 else "low"
    return "medium" if score >= 70 else "low"


def compute_score(
    evidence: ScoreInput,
    *,
    weights: dict | None = None,
    flag_threshold: int = 70,
    watch_threshold: int = 40,
    stale_days: int = 30,
    now: datetime | None = None,
) -> ScoreResult:
    weights = {**DEFAULT_WEIGHTS, **(weights or {})}

    if evidence.allowlisted:
        return ScoreResult(
            score=0,
            severity="low",
            status="allowlisted",
            breakdown=[{"factor": "allowlist", "points": 0}],
        )

    breakdown: list[dict] = []
    total = 0

    remaining = weights["source_mention_max"]
    for name, reliability in sorted(evidence.sources, key=lambda item: item[1], reverse=True):
        points = round(weights["source_mention"] * float(reliability))
        points = max(0, min(points, remaining))
        if points:
            breakdown.append({"factor": f"source:{name}", "points": points})
            total += points
            remaining -= points

    corroboration = min(
        max(len(evidence.sources) - 1, 0) * weights["corroboration"],
        weights["corroboration_max"],
    )
    if corroboration:
        breakdown.append({"factor": "corroboration", "points": corroboration})
        total += corroboration

    malicious_total = 0
    for enrichment in evidence.enrichments:
        verdict = enrichment.get("verdict")
        provider = enrichment.get("provider")
        if verdict in ("malicious", "suspicious"):
            provider_score = enrichment.get("provider_score")
            if provider_score is None:
                points = weights["enrichment_malicious"] if verdict == "malicious" else 8
            else:
                points = round(10 + 15 * max(0, min(100, provider_score)) / 100)
                if verdict == "suspicious":
                    points = max(5, points // 2)
            points = min(points, weights["enrichment_max"] - malicious_total)
            if points > 0:
                breakdown.append({"factor": f"enrich:{provider}", "points": points})
                total += points
                malicious_total += points
        elif verdict in ("clean", "benign"):
            penalty = weights["provider_clean_penalty"]
            breakdown.append({"factor": f"clean:{provider}", "points": -penalty})
            total -= penalty

    if evidence.honeypot_hit_count >= 1:
        breakdown.append(
            {
                "factor": f"honeypot_hits:{evidence.honeypot_hit_count}",
                "points": weights["honeypot_hit"],
            }
        )
        total += weights["honeypot_hit"]
        if evidence.honeypot_hit_count >= 10 or evidence.honeypot_count >= 2:
            breakdown.append(
                {"factor": "honeypot_extra", "points": weights["honeypot_extra"]}
            )
            total += weights["honeypot_extra"]

    now = now or utcnow()
    if evidence.last_seen is not None and evidence.last_seen < now - timedelta(days=stale_days):
        breakdown.append({"factor": "stale_indicator", "points": -weights["stale_penalty"]})
        total -= weights["stale_penalty"]

    score = max(0, min(100, total))
    if score >= flag_threshold:
        status = "flagged"
    elif score >= watch_threshold:
        status = "watch"
    else:
        status = "stored"

    return ScoreResult(
        score=score,
        severity=_severity(evidence.category, score),
        status=status,
        breakdown=breakdown,
    )
