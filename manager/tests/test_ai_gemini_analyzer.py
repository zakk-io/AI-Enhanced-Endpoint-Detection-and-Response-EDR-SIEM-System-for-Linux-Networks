from app.ai import gemini_analyzer
from app.ai.gemini_client import GeminiClientError

VERDICT = {"summary": "[ssh_bruteforce] 5 failed attempts", "matched_rules": ["ssh_bruteforce"]}

VALID_JSON = (
    '{"threat_detected": true, "threat_level": "high", "confidence_score": 0.8, '
    '"analysis_summary": "Looks bad.", "recommended_action": "Block the IP."}'
)


def test_analyze_batch_returns_none_when_no_api_key(app):
    app.config["GEMINI_API_KEY"] = ""
    result = gemini_analyzer.analyze_batch([], VERDICT)
    assert result is None


def test_analyze_batch_returns_none_when_gemini_call_fails(app, monkeypatch):
    app.config["GEMINI_API_KEY"] = "fake-key"

    def fake_call(prompt):
        raise GeminiClientError("boom")

    monkeypatch.setattr(gemini_analyzer, "call_gemini", fake_call)
    result = gemini_analyzer.analyze_batch([], VERDICT)
    assert result is None


def test_analyze_batch_returns_none_for_invalid_json(app, monkeypatch):
    app.config["GEMINI_API_KEY"] = "fake-key"
    monkeypatch.setattr(gemini_analyzer, "call_gemini", lambda prompt: "not json")

    result = gemini_analyzer.analyze_batch([], VERDICT)
    assert result is None


def test_analyze_batch_returns_parsed_result_for_valid_json(app, monkeypatch):
    app.config["GEMINI_API_KEY"] = "fake-key"
    monkeypatch.setattr(gemini_analyzer, "call_gemini", lambda prompt: VALID_JSON)

    result = gemini_analyzer.analyze_batch([], VERDICT)
    assert result["threat_level"] == "high"
    assert result["confidence_score"] == 0.8
    assert result["recommended_action"] == "Block the IP."
