"""Mock platform adapter: reads sample honeypot events, logs blocks and alerts."""

import json
import logging
from datetime import UTC, datetime
from pathlib import Path

from ..models.base import utcnow
from .base import BlockResult, PlatformAdapter, PlatformAttack

logger = logging.getLogger(__name__)

DEFAULT_EVENTS_PATH = Path(__file__).resolve().parents[2] / "data" / "honeypot_events.json"


def _parse_timestamp(value: str | None) -> datetime:
    if not value:
        return utcnow()
    parsed = datetime.fromisoformat(value)
    if parsed.tzinfo is not None:
        parsed = parsed.astimezone(UTC).replace(tzinfo=None)
    return parsed


class MockPlatformAdapter(PlatformAdapter):
    name = "mock"

    def __init__(self, events_path: Path | str | None = None):
        self.events_path = Path(events_path) if events_path else DEFAULT_EVENTS_PATH

    def get_protected_assets(self) -> list[str]:
        return []

    def get_attacks(self, since: datetime | None = None) -> list[PlatformAttack]:
        if not self.events_path.exists():
            return []

        payload = json.loads(self.events_path.read_text(encoding="utf-8"))
        attacks = [
            PlatformAttack(
                attacker_ip=item["attacker_ip"],
                honeypot_id=item.get("honeypot_id"),
                port=item.get("port"),
                protocol=item.get("protocol"),
                attack_type=item.get("attack_type"),
                payload_summary=item.get("payload_summary"),
                occurred_at=_parse_timestamp(item.get("timestamp")),
                external_id=item.get("external_id"),
            )
            for item in payload
        ]
        if since is not None:
            attacks = [attack for attack in attacks if attack.occurred_at > since]
        return attacks

    def push_alert(self, alert) -> None:
        logger.info("mock push_alert: alert %s '%s'", alert.id, alert.title)

    def block_ip(self, ip: str, reason: str) -> BlockResult:
        logger.info("mock block_ip: %s (%s)", ip, reason)
        return BlockResult(success=True, message="mock block recorded", rule_id=f"mock-{ip}")

    def unblock_ip(self, ip: str) -> BlockResult:
        logger.info("mock unblock_ip: %s", ip)
        return BlockResult(success=True, message="mock unblock recorded")
