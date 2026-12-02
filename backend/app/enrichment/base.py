"""BaseEnricher interface shared by all enrichment providers."""

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime

import httpx

from ..models.base import utcnow


@dataclass
class EnrichmentResult:
    provider: str
    verdict: str = "unknown"
    score: int | None = None
    raw: dict | None = None
    fetched_at: datetime = field(default_factory=utcnow)


class BaseEnricher(ABC):
    """Look up one IoC against an external intelligence provider.

    Providers are only consulted for IPv4 indicators and are disabled when their
    API key is missing, so the pipeline degrades gracefully without credentials.
    """

    name: str = ""
    requires_key: bool = True
    supported_types: tuple[str, ...] = ("ipv4",)

    def __init__(
        self,
        api_key: str = "",
        transport: httpx.BaseTransport | None = None,
        timeout: float = 10.0,
    ):
        self.api_key = api_key
        self.transport = transport
        self.timeout = timeout

    @property
    def enabled(self) -> bool:
        return not self.requires_key or bool(self.api_key)

    def supports(self, ioc_type: str) -> bool:
        return ioc_type in self.supported_types

    @abstractmethod
    def enrich(self, ioc) -> EnrichmentResult:
        """Return a provider verdict for the given IoC."""
        raise NotImplementedError
