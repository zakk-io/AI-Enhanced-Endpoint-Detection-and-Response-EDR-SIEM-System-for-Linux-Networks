"""Shared pagination query-param parsing for list endpoints.

Invalid or out-of-range values are clamped to sane defaults rather than
rejected - these are read-only dashboard endpoints, not the strict
agent-ingestion protocol.
"""

DEFAULT_LIMIT = 50
MAX_LIMIT = 200


def parse_pagination(args):
    limit = _parse_int(args.get("limit"), DEFAULT_LIMIT, minimum=1, maximum=MAX_LIMIT)
    offset = _parse_int(args.get("offset"), 0, minimum=0, maximum=None)
    return limit, offset


def _parse_int(value, default, minimum, maximum):
    if value is None:
        return default
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        return default
    if minimum is not None:
        parsed = max(parsed, minimum)
    if maximum is not None:
        parsed = min(parsed, maximum)
    return parsed
