"""abuse.ch Feodo Tracker collector."""

import json
from datetime import UTC, datetime

import httpx

from .base import BaseCollector, RawItemData

FEODO_URL = "https://feodotracker.abuse.ch/downloads/ipblocklist.json"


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


class FeodoCollector(BaseCollector):
    name = "feodo"
    reliability = 0.90

    def __init__(self, url: str = FEODO_URL, timeout: float = 30.0, transport=None) -> None:
        self.url = url
        self.timeout = timeout
        self._transport = transport

    def collect(self, since: datetime | None = None) -> list[RawItemData]:
        with httpx.Client(timeout=self.timeout, transport=self._transport) as client:
            response = client.get(self.url, headers={"User-Agent": "DWIO/0.1"})
            response.raise_for_status()
            payload = response.json()

        entries = payload if isinstance(payload, list) else payload.get("data", [])
        items: list[RawItemData] = []
        for entry in entries:
            ip = entry.get("ip_address")
            if not ip:
                continue
            items.append(
                RawItemData(
                    content=json.dumps(entry, sort_keys=True),
                    external_id=str(ip),
                    url=self.url,
                    published_at=_parse_timestamp(entry.get("first_seen")),
                )
            )
        return items
