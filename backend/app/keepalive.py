"""Periodic self-ping so hosts that suspend idle services (e.g. Render) stay warm."""

import asyncio
import logging
import os

import httpx

from .config import settings

logger = logging.getLogger(__name__)

DEFAULT_KEEPALIVE_URL = f"http://127.0.0.1:{os.getenv('PORT', '8000')}/keep-alive"


async def run_keepalive(stop_event: asyncio.Event) -> None:
    """GET ``keep_alive_url`` every ``keep_alive_interval_seconds`` until stopped."""
    url = settings.keep_alive_url or DEFAULT_KEEPALIVE_URL
    interval = max(1, settings.keep_alive_interval_seconds)
    logger.info("keep-alive started: url=%s interval=%ss", url, interval)

    async with httpx.AsyncClient(timeout=5.0) as client:
        while not stop_event.is_set():
            try:
                response = await client.get(url)
                if response.status_code >= 400:
                    logger.warning("keep-alive ping returned status=%s", response.status_code)
            except Exception as exc:  # noqa: BLE001 - never crash the task
                logger.warning("keep-alive ping failed: %s", exc)

            try:
                await asyncio.wait_for(stop_event.wait(), timeout=interval)
            except asyncio.TimeoutError:  # noqa: UP041 - py3.10 compatibility
                continue

    logger.info("keep-alive stopped")
