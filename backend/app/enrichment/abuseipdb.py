"""AbuseIPDB enrichment provider."""

import httpx

from .base import BaseEnricher, EnrichmentResult

API_URL = "https://api.abuseipdb.com/api/v2/check"
RAW_FIELDS = (
    "countryCode",
    "isp",
    "usageType",
    "totalReports",
    "numDistinctUsers",
    "lastReportedAt",
    "isTor",
)


class AbuseIPDBEnricher(BaseEnricher):
    name = "abuseipdb"

    def enrich(self, ioc) -> EnrichmentResult:
        with httpx.Client(transport=self.transport, timeout=self.timeout) as client:
            response = client.get(
                API_URL,
                params={"ipAddress": ioc.value, "maxAgeInDays": 90},
                headers={"Key": self.api_key, "Accept": "application/json"},
            )
            response.raise_for_status()
            payload = response.json().get("data", {}) or {}

        score = int(payload.get("abuseConfidenceScore") or 0)
        if score >= 75:
            verdict = "malicious"
        elif score >= 25:
            verdict = "suspicious"
        elif score == 0:
            verdict = "clean"
        else:
            verdict = "unknown"

        raw = {key: payload.get(key) for key in RAW_FIELDS}
        raw["ipAddress"] = payload.get("ipAddress")
        return EnrichmentResult(
            provider=self.name, verdict=verdict, score=score, raw=raw
        )
