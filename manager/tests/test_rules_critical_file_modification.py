from datetime import datetime, timezone

from app.rules.critical_file_modification import evaluate
from tests.factories import make_agent, make_event

BASE_TIME = datetime(2026, 6, 20, 10, 0, 0, tzinfo=timezone.utc)


def test_passwd_modification_is_critical(app):
    agent = make_agent()
    event = make_event(agent, "file_integrity", "Modified file: /etc/passwd", BASE_TIME, "1")
    result = evaluate(event)
    assert result["threat_level"] == "critical"
    assert "/etc/passwd" in result["reason"]


def test_non_critical_file_is_ignored(app):
    agent = make_agent()
    event = make_event(agent, "file_integrity", "Modified file: /home/user/notes.txt", BASE_TIME, "2")
    assert evaluate(event) is None


def test_non_file_integrity_event_is_ignored(app):
    agent = make_agent()
    event = make_event(agent, "auth", "Modified file: /etc/passwd", BASE_TIME, "3")
    assert evaluate(event) is None
