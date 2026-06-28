"""AI analysis package: Gemini-backed threat analysis for suspicious events.

analyze_batch(events, rule_verdict) sends a batch of related events to
Gemini and returns a validated analysis dict, or None if the API key
is missing, the call fails, or the response doesn't match the
expected schema. Callers should fall back to rule-based classification
when None is returned.
"""

from app.ai.gemini_analyzer import analyze_batch

__all__ = ["analyze_batch"]
