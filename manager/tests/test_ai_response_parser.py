import pytest

from app.ai.response_parser import InvalidAIResponseError, parse_response

VALID_JSON = (
    '{"threat_detected": true, "threat_level": "high", "confidence_score": 0.75, '
    '"analysis_summary": "Suspicious activity.", "recommended_action": "Investigate."}'
)


def test_parse_valid_response():
    result = parse_response(VALID_JSON)
    assert result["threat_detected"] is True
    assert result["threat_level"] == "high"
    assert result["confidence_score"] == 0.75
    assert result["analysis_summary"] == "Suspicious activity."
    assert result["recommended_action"] == "Investigate."


def test_parse_rejects_invalid_json():
    with pytest.raises(InvalidAIResponseError):
        parse_response("not json")


def test_parse_rejects_non_object_json():
    with pytest.raises(InvalidAIResponseError):
        parse_response("[1, 2, 3]")


def test_parse_rejects_missing_field():
    payload = '{"threat_detected": true, "threat_level": "high"}'
    with pytest.raises(InvalidAIResponseError):
        parse_response(payload)


def test_parse_rejects_invalid_threat_level():
    payload = (
        '{"threat_detected": true, "threat_level": "extreme", "confidence_score": 0.5, '
        '"analysis_summary": "x", "recommended_action": "y"}'
    )
    with pytest.raises(InvalidAIResponseError):
        parse_response(payload)


def test_parse_rejects_out_of_range_confidence():
    payload = (
        '{"threat_detected": true, "threat_level": "high", "confidence_score": 1.5, '
        '"analysis_summary": "x", "recommended_action": "y"}'
    )
    with pytest.raises(InvalidAIResponseError):
        parse_response(payload)


def test_parse_rejects_empty_summary():
    payload = (
        '{"threat_detected": true, "threat_level": "high", "confidence_score": 0.5, '
        '"analysis_summary": "   ", "recommended_action": "y"}'
    )
    with pytest.raises(InvalidAIResponseError):
        parse_response(payload)


def test_parse_rejects_non_boolean_threat_detected():
    payload = (
        '{"threat_detected": "yes", "threat_level": "high", "confidence_score": 0.5, '
        '"analysis_summary": "x", "recommended_action": "y"}'
    )
    with pytest.raises(InvalidAIResponseError):
        parse_response(payload)
