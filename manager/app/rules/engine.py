"""Aggregates all detection rules into a single verdict for an event."""

from app.constants import THREAT_LEVEL_ORDER
from app.rules import critical_file_modification, ssh_bruteforce, sudo_failure, suspicious_command

RULES = [
    ssh_bruteforce.evaluate,
    sudo_failure.evaluate,
    suspicious_command.evaluate,
    critical_file_modification.evaluate,
]


def evaluate_event(event):
    """Run every rule against the event. Returns an aggregate verdict dict."""
    matches = [result for result in (rule(event) for rule in RULES) if result is not None]

    if not matches:
        return {
            "suspicious": False,
            "threat_level": "none",
            "summary": "No suspicious patterns matched by rule engine.",
            "matched_rules": [],
        }

    highest = max(matches, key=lambda m: THREAT_LEVEL_ORDER.index(m["threat_level"]))
    summary = "; ".join(f"[{m['rule_name']}] {m['reason']}" for m in matches)

    return {
        "suspicious": True,
        "threat_level": highest["threat_level"],
        "summary": summary,
        "matched_rules": [m["rule_name"] for m in matches],
    }
