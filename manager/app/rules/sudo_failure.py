"""Detects failed and repeated sudo authentication attempts."""

import re
from datetime import timedelta

from app.models import Event

RULE_NAME = "sudo_failure"

FAILURE_PATTERN = re.compile(
    r"sudo.*(incorrect password|authentication failure|not in the sudoers)", re.IGNORECASE
)

REPEAT_THRESHOLD = 3
WINDOW_MINUTES = 5


def evaluate(event):
    if event.event_type != "auth":
        return None
    if not FAILURE_PATTERN.search(event.raw_message):
        return None

    window_start = event.created_at - timedelta(minutes=WINDOW_MINUTES)
    recent = Event.query.filter(
        Event.agent_id == event.agent_id,
        Event.event_type == "auth",
        Event.created_at >= window_start,
        Event.created_at <= event.created_at,
    ).all()
    failure_count = sum(1 for e in recent if FAILURE_PATTERN.search(e.raw_message))

    if failure_count >= REPEAT_THRESHOLD:
        return {
            "rule_name": RULE_NAME,
            "threat_level": "high",
            "reason": (
                f"{failure_count} failed sudo attempts from this agent "
                f"within {WINDOW_MINUTES} minutes"
            ),
        }

    return {
        "rule_name": RULE_NAME,
        "threat_level": "medium",
        "reason": "Failed sudo authentication attempt",
    }
