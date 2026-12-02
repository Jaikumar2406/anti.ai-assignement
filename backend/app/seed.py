"""Seed sources, allowlist and settings for local/demo use."""

from sqlalchemy.orm import Session

from .db import SessionLocal
from .models import AllowlistEntry, Honeypot, Setting, Source

SOURCES = [
    {"name": "threatfox", "type": "feed", "reliability": 0.85},
    {"name": "feodo", "type": "feed", "reliability": 0.90},
    {"name": "otx", "type": "feed", "reliability": 0.60},
    {"name": "ransomware_live", "type": "leak_tracker", "reliability": 0.70},
    {"name": "sim_forum", "type": "forum", "reliability": 0.40},
]

ALLOWLIST = [
    ("8.8.8.8/32", "Google Public DNS"),
    ("8.8.4.4/32", "Google Public DNS"),
    ("1.1.1.1/32", "Cloudflare DNS"),
    ("1.0.0.1/32", "Cloudflare DNS"),
    ("9.9.9.9/32", "Quad9 DNS"),
]

HONEYPOTS = [
    {"external_id": "HP-01", "name": "HTTP honeypot", "protected_ip": "192.0.2.10"},
    {"external_id": "HP-02", "name": "SSH honeypot", "protected_ip": "192.0.2.11"},
    {"external_id": "HP-03", "name": "SMB honeypot", "protected_ip": "192.0.2.12"},
]

SETTINGS = {
    "flag_threshold": 70,
    "watch_threshold": 40,
    "auto_block_enabled": False,
    "weights": {
        "source_mention": 20,
        "honeypot_hit": 30,
        "enrichment_malicious": 20,
    },
}


def seed(db: Session | None = None) -> dict[str, int]:
    owns_session = db is None
    db = db or SessionLocal()
    counts = {"sources": 0, "allowlist": 0, "honeypots": 0, "settings": 0}

    try:
        for data in SOURCES:
            if db.query(Source).filter_by(name=data["name"]).first():
                continue
            db.add(Source(**data))
            counts["sources"] += 1

        for cidr, reason in ALLOWLIST:
            if db.query(AllowlistEntry).filter_by(cidr=cidr).first():
                continue
            db.add(AllowlistEntry(cidr=cidr, reason=reason, origin="seed", created_by="seed"))
            counts["allowlist"] += 1

        for data in HONEYPOTS:
            if db.query(Honeypot).filter_by(external_id=data["external_id"]).first():
                continue
            db.add(Honeypot(**data))
            counts["honeypots"] += 1

        for key, value in SETTINGS.items():
            if db.get(Setting, key):
                continue
            db.add(Setting(key=key, value=value))
            counts["settings"] += 1

        db.commit()
        return counts
    finally:
        if owns_session:
            db.close()


if __name__ == "__main__":
    print(seed())
