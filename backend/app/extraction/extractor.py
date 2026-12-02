"""Refang and regex/IoC extraction."""

import ipaddress
import re
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from .context import classify

_URL_RE = re.compile(r"\bhttps?://[^\s<>\"'`]+", re.IGNORECASE)
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_IPV6_RE = re.compile(r"(?<![\w:.])[0-9A-Fa-f:]{2,39}(?![\w:.])")
_DOMAIN_RE = re.compile(
    r"(?<![\w.-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}(?![\w.-])",
    re.IGNORECASE,
)
_HASH_RES: list[tuple[str, re.Pattern[str]]] = [
    ("sha256", re.compile(r"\b[0-9A-Fa-f]{64}\b")),
    ("sha1", re.compile(r"\b[0-9A-Fa-f]{40}\b")),
    ("md5", re.compile(r"\b[0-9A-Fa-f]{32}\b")),
]

_DEFANG_PATTERNS = [
    (re.compile(r"\[dot\]|\(dot\)|\{dot\}", re.IGNORECASE), "."),
    (re.compile(r"\[\.\]|\(\.\)|\{\.\}", re.IGNORECASE), "."),
    (re.compile(r"\[:\]|\(:\)", re.IGNORECASE), ":"),
    (re.compile(r"\[at\]|\(at\)|\{at\}", re.IGNORECASE), "@"),
    (re.compile(r"hxxps", re.IGNORECASE), "https"),
    (re.compile(r"hxxp", re.IGNORECASE), "http"),
]

_EXCLUDED_DOMAINS = {"example.com", "example.org", "example.net"}
_EXCLUDED_TLDS = {"local", "test", "invalid", "localhost"}


@dataclass
class ExtractedIndicator:
    type: str
    value: str
    port: int | None = None
    threat_category: str = "unknown"
    threat_actor: str | None = None
    technique: str | None = None
    context: str = ""


@dataclass
class DiscardedIndicator:
    value: str
    reason: str


@dataclass
class ExtractionResult:
    indicators: list[ExtractedIndicator] = field(default_factory=list)
    discarded: list[DiscardedIndicator] = field(default_factory=list)


def refang(text: str) -> str:
    refanged = text
    for pattern, replacement in _DEFANG_PATTERNS:
        refanged = pattern.sub(replacement, refanged)
    return refanged


def _non_global_reason(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str:
    if ip.is_loopback:
        return "loopback_ip"
    if ip.is_link_local:
        return "link_local_ip"
    if ip.is_multicast:
        return "multicast_ip"
    if ip.is_unspecified:
        return "unspecified_ip"
    if ip.is_reserved:
        return "reserved_ip"
    if ip.is_private:
        return "private_ip"
    return "non_global_ip"


def _context(text: str, start: int, end: int, width: int = 240) -> str:
    line_start = text.rfind("\n", 0, start) + 1
    line_end = text.find("\n", end)
    if line_end == -1:
        line_end = len(text)
    snippet = text[line_start:line_end].strip()
    if len(snippet) > width:
        snippet = snippet[: width - 3] + "..."
    return snippet


def _port_after(text: str, end: int) -> int | None:
    tail = text[end : end + 40]
    match = re.match(r"\s*:\s*(\d{1,5})", tail)
    if not match:
        match = re.match(r"[^0-9]{0,6}(?:port|on)[^0-9]{0,4}(\d{1,5})", tail, re.IGNORECASE)
    if not match:
        return None
    port = int(match.group(1))
    return port if 0 < port < 65536 else None


def _looks_like_domain(value: str) -> bool:
    parts = value.split(".")
    if len(parts) < 2:
        return False
    tld = parts[-1]
    if not tld.isalpha() or not 2 <= len(tld) <= 24 or tld in _EXCLUDED_TLDS:
        return False
    return all(0 < len(part) <= 63 for part in parts)


def extract(text: str) -> ExtractionResult:
    result = ExtractionResult()
    if not text or not text.strip():
        return result

    refanged = refang(text)
    classification = classify(refanged)
    category = str(classification["category"])
    actor = classification["actor"]
    technique = classification["technique"]
    seen: set[tuple[str, str]] = set()

    def add(ind_type: str, value: str, start: int, end: int, port: int | None = None) -> None:
        key = (ind_type, value)
        if key in seen:
            return
        seen.add(key)
        result.indicators.append(
            ExtractedIndicator(
                type=ind_type,
                value=value,
                port=port,
                threat_category=category,
                threat_actor=actor,
                technique=technique,
                context=_context(refanged, start, end),
            )
        )

    for match in _URL_RE.finditer(refanged):
        url = match.group(0).rstrip(".,;:!?)]}\"'")
        if not url:
            continue
        parts = urlsplit(url)
        if not parts.netloc:
            continue
        try:
            port = parts.port
        except ValueError:
            port = None
        add("url", url, match.start(), match.start() + len(url), port)

    for match in _IPV4_RE.finditer(refanged):
        value = match.group(0)
        try:
            ip = ipaddress.ip_address(value)
        except ValueError:
            result.discarded.append(DiscardedIndicator(value, "invalid_ip"))
            continue
        if not ip.is_global:
            result.discarded.append(DiscardedIndicator(value, _non_global_reason(ip)))
            continue
        add("ipv4", value, match.start(), match.end(), _port_after(refanged, match.end()))

    for match in _IPV6_RE.finditer(refanged):
        value = match.group(0)
        if value.count(":") < 2:
            continue
        try:
            ip = ipaddress.ip_address(value)
        except ValueError:
            continue
        if ip.version != 6:
            continue
        if not ip.is_global:
            result.discarded.append(DiscardedIndicator(value, _non_global_reason(ip)))
            continue
        add("ipv6", value, match.start(), match.end(), _port_after(refanged, match.end()))

    for ind_type, pattern in _HASH_RES:
        for match in pattern.finditer(refanged):
            add(ind_type, match.group(0).lower(), match.start(), match.end())

    for match in _DOMAIN_RE.finditer(refanged):
        value = match.group(0).lower().rstrip(".")
        if value in _EXCLUDED_DOMAINS or not _looks_like_domain(value):
            continue
        try:
            ipaddress.ip_address(value)
            continue
        except ValueError:
            add("domain", value, match.start(), match.end())

    return result
