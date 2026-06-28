"""Detects suspicious shell command patterns: download-and-execute, reverse
shells, and unauthorized account changes.
"""

import re

RULE_NAME = "suspicious_command"

# Ordered most to least severe; the first match wins.
PATTERNS = [
    (
        re.compile(r"(curl|wget)\s+\S+.*\|\s*(sh|bash)", re.IGNORECASE),
        "critical",
        "Remote script download piped directly to a shell",
    ),
    (
        re.compile(r"\b(nc|ncat)\b.*-e\s+/bin/(sh|bash)", re.IGNORECASE),
        "critical",
        "Possible reverse shell via netcat",
    ),
    (
        re.compile(r"/dev/tcp/", re.IGNORECASE),
        "critical",
        "Possible reverse shell via /dev/tcp",
    ),
    (
        re.compile(r"\brm\s+-rf\s+/(\s|$)", re.IGNORECASE),
        "critical",
        "Destructive recursive delete of the root filesystem",
    ),
    (
        re.compile(r"\bbase64\s+-d\b.*\|\s*(sh|bash)", re.IGNORECASE),
        "high",
        "Base64-decoded payload piped to a shell",
    ),
    (
        re.compile(r"\b(useradd|adduser)\b", re.IGNORECASE),
        "high",
        "Unauthorized user account creation",
    ),
    (
        re.compile(r"\bchmod\s+\+?x\b", re.IGNORECASE),
        "medium",
        "File made executable",
    ),
]


def evaluate(event):
    if event.event_type != "shell_command":
        return None

    message = event.raw_message
    for pattern, threat_level, reason in PATTERNS:
        if pattern.search(message):
            return {"rule_name": RULE_NAME, "threat_level": threat_level, "reason": reason}

    return None
