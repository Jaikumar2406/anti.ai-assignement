"""Extraction, refang and classification tests."""

from app.extraction.context import classify
from app.extraction.extractor import extract


def test_defanged_ip_with_port_and_context():
    result = extract("New botnet C2 at 45[.]12[.]33[.]9 port 4444, Emotet related")

    ipv4 = [item for item in result.indicators if item.type == "ipv4"]
    assert len(ipv4) == 1
    assert ipv4[0].value == "45.12.33.9"
    assert ipv4[0].port == 4444
    assert ipv4[0].threat_category == "c2"
    assert ipv4[0].threat_actor == "Emotet"
    assert ipv4[0].context


def test_hxxp_url_is_refanged_with_port():
    result = extract("Panel at hxxps://45[.]12[.]33[.]9:8080/login")

    urls = [item for item in result.indicators if item.type == "url"]
    assert len(urls) == 1
    assert urls[0].value == "https://45.12.33.9:8080/login"
    assert urls[0].port == 8080


def test_private_loopback_and_reserved_ips_are_discarded():
    result = extract("internal 10.0.0.5, loop 127.0.0.1, doc 192.0.2.14, public 45.12.33.9")

    values = {item.value for item in result.indicators if item.type == "ipv4"}
    reasons = {item.value: item.reason for item in result.discarded}

    assert values == {"45.12.33.9"}
    assert reasons["10.0.0.5"] == "private_ip"
    assert reasons["127.0.0.1"] == "loopback_ip"
    assert reasons["192.0.2.14"] in {"private_ip", "reserved_ip"}


def test_multi_ioc_extraction_with_url_domain_and_hash():
    sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    result = extract(f"LockBit panel at http://lockbitsupp[.]top/gate hash {sha256}")

    types = {item.type for item in result.indicators}
    values = {item.value for item in result.indicators}

    assert {"url", "domain", "sha256"} <= types
    assert "lockbitsupp.top" in values
    assert sha256 in values
    assert all(
        item.threat_category == "ransomware"
        for item in result.indicators
        if item.type == "domain"
    )


def test_empty_text_returns_nothing():
    result = extract("   ")
    assert result.indicators == []
    assert result.discarded == []


def test_classify_unknown_when_no_keywords():
    result = classify("nothing interesting here")
    assert result["category"] == "unknown"
    assert result["actor"] is None
