from app.validators.event_validator import validate_event

ALLOWED = ["/var/log/auth.log", "shell_history"]

VALID_PAYLOAD = {
    "agent_id": "agent001",
    "hostname": "ubuntu-server",
    "log_source": "/var/log/auth.log",
    "timestamp": "2026-06-20T10:00:00Z",
    "message": "Failed password for root from 10.0.0.5",
}


def test_valid_payload_passes():
    is_valid, error = validate_event(VALID_PAYLOAD, ALLOWED)
    assert is_valid is True
    assert error is None


def test_missing_required_field_is_rejected():
    payload = {k: v for k, v in VALID_PAYLOAD.items() if k != "message"}
    is_valid, error = validate_event(payload, ALLOWED)
    assert is_valid is False
    assert "message" in error


def test_empty_agent_id_is_rejected():
    payload = dict(VALID_PAYLOAD, agent_id="   ")
    is_valid, error = validate_event(payload, ALLOWED)
    assert is_valid is False


def test_invalid_timestamp_is_rejected():
    payload = dict(VALID_PAYLOAD, timestamp="not-a-timestamp")
    is_valid, error = validate_event(payload, ALLOWED)
    assert is_valid is False


def test_disallowed_log_source_is_rejected():
    payload = dict(VALID_PAYLOAD, log_source="/etc/shadow")
    is_valid, error = validate_event(payload, ALLOWED)
    assert is_valid is False


def test_non_dict_payload_is_rejected():
    is_valid, error = validate_event(["not", "a", "dict"], ALLOWED)
    assert is_valid is False


def test_non_integer_pid_is_rejected():
    payload = dict(VALID_PAYLOAD, pid="not-a-number")
    is_valid, error = validate_event(payload, ALLOWED)
    assert is_valid is False
    assert "pid" in error
