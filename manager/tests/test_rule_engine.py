from datetime import datetime, timezone

from app.rules import evaluate_event
from tests.factories import make_agent, make_event

BASE_TIME = datetime(2026, 6, 20, 10, 0, 0, tzinfo=timezone.utc)


def test_benign_event_yields_no_suspicion(app):
    agent = make_agent()
    event = make_event(agent, "auth", "Accepted password for alice from 10.0.0.9", BASE_TIME, "1")

    verdict = evaluate_event(event)
    assert verdict["suspicious"] is False
    assert verdict["threat_level"] == "none"
    assert verdict["matched_rules"] == []


def test_suspicious_event_is_flagged_with_matched_rule(app):
    agent = make_agent()
    event = make_event(agent, "file_integrity", "Modified file: /etc/shadow", BASE_TIME, "2")

    verdict = evaluate_event(event)
    assert verdict["suspicious"] is True
    assert verdict["threat_level"] == "critical"
    assert "critical_file_modification" in verdict["matched_rules"]
    assert "/etc/shadow" in verdict["summary"]
