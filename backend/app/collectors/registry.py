"""Collector registry and lookup."""

from .base import BaseCollector
from .feodo import FeodoCollector
from .sim_forum import SimulatedForumCollector
from .threatfox import ThreatFoxCollector

_COLLECTORS: dict[str, type[BaseCollector]] = {}


def register_collector(collector_cls: type[BaseCollector]) -> type[BaseCollector]:
    if not collector_cls.name:
        raise ValueError("Collector must define a name")
    _COLLECTORS[collector_cls.name] = collector_cls
    return collector_cls


def get_collector(name: str) -> BaseCollector:
    try:
        return _COLLECTORS[name]()
    except KeyError as exc:
        raise ValueError(f"No collector registered for source '{name}'") from exc


def available_collectors() -> list[str]:
    return sorted(_COLLECTORS)


register_collector(FeodoCollector)
register_collector(ThreatFoxCollector)
register_collector(SimulatedForumCollector)
