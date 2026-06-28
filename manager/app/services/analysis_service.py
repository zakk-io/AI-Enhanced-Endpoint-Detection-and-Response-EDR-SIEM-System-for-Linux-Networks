"""Builds the final analysis result for an event: AI-backed when available
for suspicious events, rule-based otherwise (benign events never call the
AI service, keeping API cost and noise down per docs/design.md).
"""

from datetime import datetime, timedelta, timezone

from flask import current_app

from app.ai import analyze_batch
from app.extensions import db
from app.models import AnalysisResult, Event
from app.rules import evaluate_event

BATCH_WINDOW_MINUTES = 5
BATCH_MAX_EVENTS = 10


def analyze_event(event):
    verdict = evaluate_event(event)

    ai_result = analyze_batch(_gather_batch(event), verdict) if verdict["suspicious"] else None

    analysis = AnalysisResult(
        event_id=event.id,
        analyzed_at=datetime.now(timezone.utc),
        **_resolve_fields(verdict, ai_result),
    )
    db.session.add(analysis)
    db.session.commit()
    return analysis


def reanalyze_with_ai(analysis_result):
    """Re-run AI on an existing AnalysisResult that previously fell back to rule-based.

    Only runs AI if the result is suspicious (threat_detected=True) and has not
    already been AI-analyzed (confidence_score is None).
    Returns True if AI successfully updated the result, False otherwise.
    """
    if not analysis_result.threat_detected:
        current_app.logger.debug(
            "Skipping re-analysis for event %s: not a threat", analysis_result.event_id
        )
        return False

    if analysis_result.confidence_score is not None:
        current_app.logger.debug(
            "Skipping re-analysis for event %s: already AI-analyzed", analysis_result.event_id
        )
        return False

    event = analysis_result.event
    if event is None:
        current_app.logger.warning("Re-analysis aborted: event %s not found", analysis_result.event_id)
        return False

    verdict = evaluate_event(event)
    if not verdict["suspicious"]:
        return False

    ai_result = analyze_batch(_gather_batch(event), verdict)
    if ai_result is None:
        return False

    analysis_result.threat_detected = ai_result["threat_detected"]
    analysis_result.threat_level = ai_result["threat_level"]
    analysis_result.confidence_score = ai_result["confidence_score"]
    analysis_result.analysis_summary = ai_result["analysis_summary"]
    analysis_result.recommended_action = ai_result["recommended_action"]
    analysis_result.analyzed_at = datetime.now(timezone.utc)
    db.session.commit()
    return True


def reanalyze_all_missed():
    """Re-run AI on every threat that previously fell back to rule-based.

    Returns a dict with counts: upgraded (AI succeeded), skipped, failed.
    """
    missed = (
        AnalysisResult.query
        .filter_by(threat_detected=True)
        .filter(AnalysisResult.confidence_score.is_(None))
        .all()
    )

    upgraded = skipped = failed = 0
    for result in missed:
        try:
            if reanalyze_with_ai(result):
                upgraded += 1
            else:
                skipped += 1
        except Exception as exc:
            current_app.logger.error(
                "Re-analysis failed for analysis_result id=%s: %s", result.id, exc
            )
            failed += 1

    return {"upgraded": upgraded, "skipped": skipped, "failed": failed, "total": len(missed)}


def _resolve_fields(verdict, ai_result):
    if ai_result is not None:
        return {
            "threat_detected": ai_result["threat_detected"],
            "threat_level": ai_result["threat_level"],
            "confidence_score": ai_result["confidence_score"],
            "analysis_summary": ai_result["analysis_summary"],
            "recommended_action": ai_result["recommended_action"],
        }

    return {
        "threat_detected": verdict["suspicious"],
        "threat_level": verdict["threat_level"],
        "confidence_score": None,
        "analysis_summary": verdict["summary"],
        "recommended_action": None,
    }


def _gather_batch(event):
    """Recent events from the same agent, for AI context on the triggering event."""
    window_start = event.created_at - timedelta(minutes=BATCH_WINDOW_MINUTES)
    related = (
        Event.query.filter(
            Event.agent_id == event.agent_id,
            Event.created_at >= window_start,
            Event.created_at <= event.created_at,
        )
        .order_by(Event.created_at)
        .limit(BATCH_MAX_EVENTS)
        .all()
    )
    if event not in related:
        related.append(event)
    return related
