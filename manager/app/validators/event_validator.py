"""Validates incoming agent event payloads against docs/protocol.md."""

from datetime import datetime

REQUIRED_FIELDS = ["agent_id", "hostname", "log_source", "timestamp", "message"]
OPTIONAL_STRING_FIELDS = ("ip_address", "process_name", "severity_hint")


def validate_event(payload, allowed_log_sources):
    """Return (is_valid, error_reason). error_reason is None when valid."""
    if not isinstance(payload, dict):
        return False, "payload must be a JSON object"

    for field in REQUIRED_FIELDS:
        if field not in payload:
            return False, f"missing required field: {field}"

    if not _is_non_empty_string(payload["agent_id"]):
        return False, "agent_id must be a non-empty string"

    if not _is_non_empty_string(payload["hostname"]):
        return False, "hostname must be a non-empty string"

    if not _is_non_empty_string(payload["message"]):
        return False, "message must be a non-empty string"

    log_source = payload["log_source"]
    if not isinstance(log_source, str) or log_source not in allowed_log_sources:
        return False, f"log_source must be one of: {', '.join(allowed_log_sources)}"

    timestamp = payload["timestamp"]
    if not isinstance(timestamp, str) or not _is_iso8601(timestamp):
        return False, "timestamp must be ISO-8601"

    pid = payload.get("pid")
    if pid is not None and not isinstance(pid, int):
        return False, "pid must be an integer"

    for field in OPTIONAL_STRING_FIELDS:
        value = payload.get(field)
        if value is not None and not isinstance(value, str):
            return False, f"{field} must be a string"

    return True, None


def _is_non_empty_string(value):
    return isinstance(value, str) and bool(value.strip())


def _is_iso8601(value):
    try:
        datetime.fromisoformat(value.replace("Z", "+00:00"))
        return True
    except ValueError:
        return False
