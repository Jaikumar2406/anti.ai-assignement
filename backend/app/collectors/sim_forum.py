"""Simulated dark web forum/paste collector for demos."""

import json
from datetime import UTC, datetime
from pathlib import Path

from .base import BaseCollector, RawItemData

DEFAULT_PATH = Path(__file__).resolve().parents[2] / "data" / "sim_forum_posts.json"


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


class SimulatedForumCollector(BaseCollector):
    name = "sim_forum"
    reliability = 0.40

    def __init__(self, path: str | Path | None = None) -> None:
        self.path = Path(path) if path else DEFAULT_PATH

    def collect(self, since: datetime | None = None) -> list[RawItemData]:
        posts = json.loads(self.path.read_text(encoding="utf-8"))
        items: list[RawItemData] = []
        for post in posts:
            content = post.get("content", "")
            title = post.get("title")
            if title:
                content = f"{title}\n{content}"
            items.append(
                RawItemData(
                    content=content,
                    external_id=post.get("external_id"),
                    url=post.get("url"),
                    published_at=_parse_timestamp(post.get("published_at")),
                )
            )
        return items
