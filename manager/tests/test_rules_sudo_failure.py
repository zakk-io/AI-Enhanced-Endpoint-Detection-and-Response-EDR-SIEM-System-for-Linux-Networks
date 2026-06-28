from datetime import datetime, timedelta, timezone

from app.rules.sudo_failure import evaluate
from tests.factories import make_agent, make_event

BASE_TIME = datetime(2026, 6, 20, 10, 0, 0, tzinfo=timezone.utc)


def test_single_sudo_failure_is_medium(app):
    agent = make_agent()
    event = make_event(agent, "auth", "user : sudo : incorrect password attempt", BASE_TIME, "1")
    result = evaluate(event)
    assert result is not None
    assert result["threat_level"] == "medium"


def test_repeated_sudo_failures_escalate_to_high(app):
    agent = make_agent()
    for i in range(2):
        make_event(
            agent, "auth", "user : sudo : incorrect password attempt", BASE_TIME + timedelta(seconds=i * 5), str(i)
        )

    third = make_event(
        agent, "auth", "user : sudo : incorrect password attempt", BASE_TIME + timedelta(seconds=20), "3"
    )
    result = evaluate(third)
    assert result["threat_level"] == "high"


def test_non_sudo_auth_event_is_ignored(app):
    agent = make_agent()
    event = make_event(agent, "auth", "Failed password for root from 10.0.0.5", BASE_TIME, "x")
    assert evaluate(event) is None


def test_non_auth_event_is_ignored(app):
    agent = make_agent()
    event = make_event(agent, "shell_command", "sudo: incorrect password attempt", BASE_TIME, "y")
    assert evaluate(event) is None
