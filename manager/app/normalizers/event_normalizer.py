"""Normalizes a validated agent payload into Event model fields."""

import json
import uuid
from datetime import datetime, timezone


def normalize_event(payload, log_source_event_types):
    """Build the fields needed to construct an Event row from a validated payload.

    log_source_event_types maps a log_source string to an event_type (see
    config.DEFAULT_LOG_SOURCE_EVENT_TYPES); unrecognized sources default to
    "generic".
    """
    occurred_at = _parse_timestamp(payload["timestamp"])
    log_source = payload["log_source"]

    parsed_message = {
        "log_source": log_source,
        "ip_address": payload.get("ip_address"),
        "process_name": payload.get("process_name"),
        "pid": payload.get("pid"),
        "occurred_at": occurred_at.isoformat(),
    }

    return {
        "event_id": str(uuid.uuid4()),
        "event_type": log_source_event_types.get(log_source, "generic"),
        "severity_hint": payload.get("severity_hint"),
        "raw_message": payload["message"],
        "parsed_message": json.dumps(parsed_message),
        "occurred_at": occurred_at,
    }


def _parse_timestamp(value):
    occurred_at = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if occurred_at.tzinfo is None:
        occurred_at = occurred_at.replace(tzinfo=timezone.utc)
    return occurred_at
