"""abuse.ch ThreatFox collector."""

import json
from datetime import UTC, datetime

import httpx

from ..config import settings
from .base import BaseCollector, RawItemData

THREATFOX_URL = "https://threatfox-api.abuse.ch/api/v1/"


def _parse_timestamp(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(str(value).strip())
    except ValueError:
        return None
    if parsed.tzinfo is not None:
        parsed = parsed.astimezone(UTC).replace(tzinfo=None)
    return parsed


class ThreatFoxCollector(BaseCollector):
    name = "threatfox"
    reliability = 0.85

    def __init__(
        self,
        auth_key: str | None = None,
        url: str = THREATFOX_URL,
        days: int = 1,
        timeout: float = 30.0,
        transport=None,
    ) -> None:
        self.auth_key = auth_key if auth_key is not None else settings.abusech_auth_key
        self.url = url
        self.days = days
        self.timeout = timeout
        self._transport = transport

    def collect(self, since: datetime | None = None) -> list[RawItemData]:
        if not self.auth_key:
            raise ValueError("ABUSECH_AUTH_KEY is required for the ThreatFox collector")

        payload = {"query": "get_iocs", "days": self.days}
        with httpx.Client(timeout=self.timeout, transport=self._transport) as client:
            response = client.post(
                self.url,
                json=payload,
                headers={
                    "Auth-Key": self.auth_key,
                    "User-Agent": "DWIO/0.1",
                },
            )
            response.raise_for_status()
            body = response.json()

        if body.get("query_status") != "ok":
            raise ValueError(f"ThreatFox query failed: {body.get('query_status')}")

        items: list[RawItemData] = []
        for entry in body.get("data") or []:
            ioc = entry.get("ioc")
            if not ioc:
                continue
            items.append(
                RawItemData(
                    content=json.dumps(entry, sort_keys=True),
                    external_id=str(entry.get("id", ioc)),
                    url=self.url,
                    published_at=_parse_timestamp(entry.get("first_seen")),
                )
            )
        return items
