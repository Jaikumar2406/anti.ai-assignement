"""Threat category, actor and technique classification from text."""

CATEGORY_RULES: list[tuple[str, tuple[str, ...]]] = [
    ("c2", ("c2", "c&c", "command and control", "command & control", "beacon")),
    (
        "ransomware",
        ("ransomware", "ransom", "lockbit", "alphv", "blackcat", "clop", "conti", "ryuk"),
    ),
    ("phishing", ("phishing", "credential", "login page", "spoofed")),
    ("bruteforce", ("bruteforce", "brute force", "brute-force", "hydra", "ssh_bruteforce")),
    ("scanner", ("scanner", "masscan", "zmap", "port scan", "shodan", "scan")),
    ("botnet", ("botnet", "mirai", "gafgyt", "booter", "ddos", "bot herder")),
    ("malware", ("malware", "loader", "dropper", "trojan", "stealer", "rat", "infostealer")),
]

FAMILIES: dict[str, str] = {
    "emotet": "Emotet",
    "trickbot": "TrickBot",
    "qakbot": "QakBot",
    "dridex": "Dridex",
    "lockbit": "LockBit",
    "alphv": "ALPHV",
    "blackcat": "BlackCat",
    "conti": "Conti",
    "ryuk": "Ryuk",
    "clop": "Clop",
    "mirai": "Mirai",
    "gafgyt": "Gafgyt",
    "cobalt strike": "Cobalt Strike",
    "icedid": "IcedID",
    "bazarloader": "BazarLoader",
    "remcos": "Remcos",
    "agenttesla": "AgentTesla",
    "redline": "RedLine",
    "asynccrat": "AsyncRAT",
}

TECHNIQUES: dict[str, str] = {
    "c2": "T1071",
    "ransomware": "T1486",
    "phishing": "T1566",
    "bruteforce": "T1110",
    "scanner": "T1046",
    "botnet": "T1584",
    "malware": "T1204",
}


def classify(text: str) -> dict[str, str | None]:
    lowered = (text or "").lower()

    category = "unknown"
    for name, keywords in CATEGORY_RULES:
        if any(keyword in lowered for keyword in keywords):
            category = name
            break

    actor = None
    for key, canonical in FAMILIES.items():
        if key in lowered:
            actor = canonical
            break

    if actor and category == "unknown":
        category = "malware"

    return {
        "category": category,
        "actor": actor,
        "technique": TECHNIQUES.get(category),
    }
