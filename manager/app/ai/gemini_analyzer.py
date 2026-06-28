"""Orchestrates a Gemini call for a suspicious event batch, with safe fallback.

Returns None (rather than raising) whenever AI analysis isn't usable, so
callers can fall back to the rule-based classification per the project's
LLM-API-failure mitigation in docs/design.md.
"""

from flask import current_app

from app.ai.gemini_client import GeminiClientError, call_gemini
from app.ai.prompt_template import build_prompt
from app.ai.response_parser import InvalidAIResponseError, parse_response


def analyze_batch(events, rule_verdict):
    """Return a validated AI analysis dict, or None if AI analysis is unavailable/invalid."""
    if not current_app.config.get("GEMINI_API_KEY"):
        current_app.logger.info("GEMINI_API_KEY not configured; using rule-based classification")
        return None

    prompt = build_prompt(events, rule_verdict)

    try:
        raw_text = call_gemini(prompt)
    except GeminiClientError as exc:
        current_app.logger.error("Gemini call failed, falling back to rule-based classification: %s", exc)
        return None

    try:
        return parse_response(raw_text)
    except InvalidAIResponseError as exc:
        current_app.logger.error(
            "Gemini returned an invalid response, falling back to rule-based classification: %s", exc
        )
        return None
