"""Platform adapters (mock for the demo, real wraps the host platform)."""

from .base import BlockResult, PlatformAdapter, PlatformAttack
from .factory import get_adapter
from .mock import MockPlatformAdapter

__all__ = [
    "BlockResult",
    "MockPlatformAdapter",
    "PlatformAdapter",
    "PlatformAttack",
    "get_adapter",
]
