"""PlatformAdapter interface: the boundary to the host honeypot platform."""

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime

from ..models.base import utcnow


@dataclass
class PlatformAttack:
    attacker_ip: str
    honeypot_id: str | None = None
    port: int | None = None
    protocol: str | None = None
    attack_type: str | None = None
    payload_summary: str | None = None
    occurred_at: datetime = field(default_factory=utcnow)
    external_id: str | None = None


@dataclass
class BlockResult:
    success: bool
    message: str = ""
    rule_id: str | None = None


class PlatformAdapter(ABC):
    name: str = ""

    @abstractmethod
    def get_protected_assets(self) -> list[str]:
        """Return IPs/CIDRs that must never be blocked."""

    @abstractmethod
    def get_attacks(self, since: datetime | None = None) -> list[PlatformAttack]:
        """Fetch honeypot attack events, optionally since a timestamp."""

    @abstractmethod
    def push_alert(self, alert) -> None:
        """Push an alert to the platform dashboard."""

    @abstractmethod
    def block_ip(self, ip: str, reason: str) -> BlockResult:
        """Ask the platform firewall to block an IP."""

    @abstractmethod
    def unblock_ip(self, ip: str) -> BlockResult:
        """Remove a previously created block rule."""
