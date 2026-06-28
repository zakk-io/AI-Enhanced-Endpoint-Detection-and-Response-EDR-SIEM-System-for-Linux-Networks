"""Detects modification of security-critical files."""

RULE_NAME = "critical_file_modification"

CRITICAL_PATHS = [
    "/etc/passwd",
    "/etc/shadow",
    "/etc/sudoers",
    "/etc/ssh/sshd_config",
    "/etc/crontab",
    "/etc/hosts",
]


def evaluate(event):
    if event.event_type != "file_integrity":
        return None

    message = event.raw_message
    for path in CRITICAL_PATHS:
        if path in message:
            return {
                "rule_name": RULE_NAME,
                "threat_level": "critical",
                "reason": f"Modification detected on critical file: {path}",
            }

    return None
