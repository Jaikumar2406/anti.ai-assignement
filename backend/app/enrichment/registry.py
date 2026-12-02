"""Enricher registry and default provider set."""

from ..config import settings
from .abuseipdb import AbuseIPDBEnricher
from .base import BaseEnricher
from .greynoise import GreyNoiseEnricher

_ENRICHERS: dict[str, type[BaseEnricher]] = {}
_KEY_SETTINGS = {
    "abuseipdb": "abuseipdb_api_key",
    "greynoise": "greynoise_api_key",
}


def register_enricher(enricher_cls: type[BaseEnricher]) -> type[BaseEnricher]:
    if not enricher_cls.name:
        raise ValueError("Enricher must define a name")
    _ENRICHERS[enricher_cls.name] = enricher_cls
    return enricher_cls


def get_enricher(name: str, **kwargs) -> BaseEnricher:
    try:
        return _ENRICHERS[name](**kwargs)
    except KeyError as exc:
        raise ValueError(f"No enricher registered for '{name}'") from exc


def available_enrichers() -> list[str]:
    return sorted(_ENRICHERS)


def default_enrichers() -> list[BaseEnricher]:
    return [
        cls(api_key=getattr(settings, _KEY_SETTINGS[cls.name], ""))
        for cls in _ENRICHERS.values()
    ]


register_enricher(AbuseIPDBEnricher)
register_enricher(GreyNoiseEnricher)
