from datetime import datetime, timedelta, timezone

from app.rules.ssh_bruteforce import evaluate
from tests.factories import make_agent, make_event

BASE_TIME = datetime(2026, 6, 20, 10, 0, 0, tzinfo=timezone.utc)


def test_single_failure_does_not_trigger(app):
    agent = make_agent()
    event = make_event(agent, "auth", "Failed password for root from 10.0.0.5", BASE_TIME, "1")
    assert evaluate(event) is None


def test_repeated_failures_trigger_high(app):
    agent = make_agent()
    for i in range(4):
        make_event(
            agent, "auth", "Failed password for root from 10.0.0.5", BASE_TIME + timedelta(seconds=i * 10), str(i)
        )

    fifth = make_event(
        agent, "auth", "Failed password for root from 10.0.0.5", BASE_TIME + timedelta(seconds=50), "5"
    )
    result = evaluate(fifth)

    assert result is not None
    assert result["threat_level"] == "high"
    assert result["rule_name"] == "ssh_bruteforce"


def test_failures_outside_window_do_not_count(app):
    agent = make_agent()
    for i in range(4):
        make_event(agent, "auth", "Failed password for root from 10.0.0.5", BASE_TIME, str(i))

    later = make_event(
        agent, "auth", "Failed password for root from 10.0.0.5", BASE_TIME + timedelta(minutes=10), "later"
    )
    assert evaluate(later) is None


def test_successful_login_after_failures_is_critical(app):
    agent = make_agent()
    for i in range(3):
        make_event(
            agent, "auth", "Failed password for root from 10.0.0.5", BASE_TIME + timedelta(seconds=i * 5), str(i)
        )

    success = make_event(
        agent, "auth", "Accepted password for root from 10.0.0.5", BASE_TIME + timedelta(seconds=30), "success"
    )
    result = evaluate(success)

    assert result is not None
    assert result["threat_level"] == "critical"


def test_successful_login_without_failures_does_not_trigger(app):
    agent = make_agent()
    success = make_event(agent, "auth", "Accepted password for alice from 10.0.0.9", BASE_TIME, "ok")
    assert evaluate(success) is None


def test_non_auth_event_is_ignored(app):
    agent = make_agent()
    event = make_event(agent, "shell_command", "Failed password for root from 10.0.0.5", BASE_TIME, "x")
    assert evaluate(event) is None


def test_accepted_publickey_after_failures_is_critical(app):
    """sshd logs "Accepted publickey ..." for key-based logins - the
    original pattern only checked "accepted password", missing this case.
    """
    agent = make_agent()
    for i in range(3):
        make_event(
            agent, "auth", "Failed password for root from 10.0.0.5", BASE_TIME + timedelta(seconds=i * 5), str(i)
        )

    success = make_event(
        agent, "auth", "Accepted publickey for root from 10.0.0.5 port 22 ssh2", BASE_TIME + timedelta(seconds=30),
        "success",
    )
    result = evaluate(success)

    assert result is not None
    assert result["threat_level"] == "critical"


def test_unrelated_pam_session_message_does_not_trigger(app):
    """Real bug found testing against a real /var/log/auth.log: PAM's
    generic "session opened for user" phrase is written by cron, sudo,
    and su sessions too, not just SSH. A successful sudo right after
    sudo failures must not be misread as a compromised SSH credential.
    """
    agent = make_agent()
    for i in range(3):
        make_event(
            agent,
            "auth",
            "sudo: alice : incorrect password attempt ; USER=root ; COMMAND=/usr/bin/whoami",
            BASE_TIME + timedelta(seconds=i * 5),
            str(i),
        )

    unrelated_session = make_event(
        agent,
        "auth",
        "sudo: pam_unix(sudo:session): session opened for user root(uid=0) by alice(uid=1000)",
        BASE_TIME + timedelta(seconds=30),
        "session",
    )
    assert evaluate(unrelated_session) is None
