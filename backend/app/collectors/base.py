"""BaseCollector interface shared by all source plugins."""

from abc import ABC, abstractmethod
from dataclasses import dataclass
from datetime import datetime


@dataclass
class RawItemData:
    content: str
    external_id: str | None = None
    url: str | None = None
    published_at: datetime | None = None


class BaseCollector(ABC):
    name: str = ""
    reliability: float = 0.5

    @abstractmethod
    def collect(self, since: datetime | None = None) -> list[RawItemData]:
        """Fetch raw items from the source."""
        raise NotImplementedError
