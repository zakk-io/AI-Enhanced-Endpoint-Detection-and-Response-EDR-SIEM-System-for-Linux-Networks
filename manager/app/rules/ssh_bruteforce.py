"""Detects repeated SSH/auth failures and successful logins that follow them."""

import re
from datetime import timedelta

from app.models import Event

RULE_NAME = "ssh_bruteforce"

FAILURE_PATTERN = re.compile(r"failed password|authentication failure", re.IGNORECASE)
# sshd's own "Accepted ..." line (covers password, publickey, and
# keyboard-interactive auth) - deliberately NOT "session opened for
# user", since that generic PAM session-module phrase is written by
# any service (cron, sudo, su, sshd alike), not SSH specifically. A
# real successful `sudo` shortly after failed sudo attempts would
# otherwise false-positive into "possible compromised credential".
SUCCESS_PATTERN = re.compile(r"accepted (password|publickey|keyboard-interactive)", re.IGNORECASE)

FAILURE_THRESHOLD = 5
ESCALATION_FAILURE_THRESHOLD = 3
WINDOW_MINUTES = 5


def evaluate(event):
    if event.event_type != "auth":
        return None

    message = event.raw_message
    if FAILURE_PATTERN.search(message):
        return _check_bruteforce(event)
    if SUCCESS_PATTERN.search(message):
        return _check_success_after_failures(event)
    return None


def _recent_auth_events(event, window_start, end_time):
    return Event.query.filter(
        Event.agent_id == event.agent_id,
        Event.event_type == "auth",
        Event.created_at >= window_start,
        Event.created_at <= end_time,
    ).all()


def _check_bruteforce(event):
    window_start = event.created_at - timedelta(minutes=WINDOW_MINUTES)
    recent = _recent_auth_events(event, window_start, event.created_at)
    failure_count = sum(1 for e in recent if FAILURE_PATTERN.search(e.raw_message))

    if failure_count >= FAILURE_THRESHOLD:
        return {
            "rule_name": RULE_NAME,
            "threat_level": "high",
            "reason": (
                f"{failure_count} failed SSH/auth attempts from this agent "
                f"within {WINDOW_MINUTES} minutes"
            ),
        }
    return None


def _check_success_after_failures(event):
    window_start = event.created_at - timedelta(minutes=WINDOW_MINUTES)
    recent = _recent_auth_events(event, window_start, event.created_at)
    failure_count = sum(
        1 for e in recent if e.id != event.id and FAILURE_PATTERN.search(e.raw_message)
    )

    if failure_count >= ESCALATION_FAILURE_THRESHOLD:
        return {
            "rule_name": RULE_NAME,
            "threat_level": "critical",
            "reason": (
                f"Successful login after {failure_count} recent failures "
                "- possible compromised credential"
            ),
        }
    return None
