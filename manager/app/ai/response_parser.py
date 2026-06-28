"""Safely parses Gemini's JSON response into a validated analysis dict."""

import json

VALID_THREAT_LEVELS = {"low", "medium", "high", "critical"}
REQUIRED_FIELDS = [
    "threat_detected",
    "threat_level",
    "confidence_score",
    "analysis_summary",
    "recommended_action",
]


class InvalidAIResponseError(Exception):
    """Raised when Gemini's response cannot be parsed into a usable analysis."""


def parse_response(raw_text):
    try:
        data = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise InvalidAIResponseError(f"response was not valid JSON: {exc}") from exc

    if not isinstance(data, dict):
        raise InvalidAIResponseError("response was not a JSON object")

    for field in REQUIRED_FIELDS:
        if field not in data:
            raise InvalidAIResponseError(f"response missing field: {field}")

    if not isinstance(data["threat_detected"], bool):
        raise InvalidAIResponseError("threat_detected must be a boolean")

    if data["threat_level"] not in VALID_THREAT_LEVELS:
        raise InvalidAIResponseError(f"threat_level must be one of {sorted(VALID_THREAT_LEVELS)}")

    confidence = data["confidence_score"]
    if isinstance(confidence, bool) or not isinstance(confidence, (int, float)) or not (0 <= confidence <= 1):
        raise InvalidAIResponseError("confidence_score must be a number between 0 and 1")

    if not isinstance(data["analysis_summary"], str) or not data["analysis_summary"].strip():
        raise InvalidAIResponseError("analysis_summary must be a non-empty string")

    if not isinstance(data["recommended_action"], str) or not data["recommended_action"].strip():
        raise InvalidAIResponseError("recommended_action must be a non-empty string")

    return {
        "threat_detected": data["threat_detected"],
        "threat_level": data["threat_level"],
        "confidence_score": float(confidence),
        "analysis_summary": data["analysis_summary"].strip(),
        "recommended_action": data["recommended_action"].strip(),
    }
