"""Adapter factory driven by PLATFORM_ADAPTER."""

from ..config import settings
from .base import PlatformAdapter
from .mock import MockPlatformAdapter


def get_adapter() -> PlatformAdapter:
    mode = (settings.platform_adapter or "mock").lower()
    if mode == "mock":
        return MockPlatformAdapter()
    raise NotImplementedError(
        f"Platform adapter '{mode}' is not available in this build; use 'mock'."
    )
