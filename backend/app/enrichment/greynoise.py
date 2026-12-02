"""GreyNoise Community enrichment provider."""

import httpx

from .base import BaseEnricher, EnrichmentResult

API_URL = "https://api.greynoise.io/v3/community/{ip}"
RAW_FIELDS = ("ip", "noise", "riot", "classification", "name", "link", "last_seen")


class GreyNoiseEnricher(BaseEnricher):
    name = "greynoise"

    def enrich(self, ioc) -> EnrichmentResult:
        headers = {"Accept": "application/json"}
        if self.api_key:
            headers["key"] = self.api_key
        with httpx.Client(transport=self.transport, timeout=self.timeout) as client:
            response = client.get(
                API_URL.format(ip=ioc.value), headers=headers
            )
            response.raise_for_status()
            payload = response.json() or {}

        classification = payload.get("classification")
        if classification == "malicious":
            verdict, score = "malicious", 100
        elif classification == "benign" or payload.get("riot"):
            verdict, score = "benign", 0
        else:
            verdict, score = "unknown", None

        raw = {key: payload.get(key) for key in RAW_FIELDS}
        return EnrichmentResult(
            provider=self.name, verdict=verdict, score=score, raw=raw
        )
