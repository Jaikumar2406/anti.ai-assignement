"""Allowlist and protected-asset lookups (IP or CIDR, checked in Python)."""

import ipaddress

from sqlalchemy.orm import Session

from ..models import AllowlistEntry, Honeypot


def _matches(value: str, cidr: str) -> bool:
    try:
        network = ipaddress.ip_network(cidr, strict=False)
        return ipaddress.ip_address(value) in network
    except ValueError:
        return False


def is_allowlisted(db: Session, value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False

    for entry in db.query(AllowlistEntry).all():
        if entry.cidr and _matches(value, entry.cidr):
            return True

    for honeypot in db.query(Honeypot).filter(Honeypot.protected_ip.is_not(None)):
        if honeypot.protected_ip and _matches(value, honeypot.protected_ip):
            return True

    return False
