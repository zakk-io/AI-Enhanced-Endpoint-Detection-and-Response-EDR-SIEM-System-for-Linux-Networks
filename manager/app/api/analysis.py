"""List analysis results, with optional filtering, for the dashboard."""

from flask import Blueprint, current_app, jsonify, request

from app.api.pagination import parse_pagination
from app.extensions import db
from app.models import AnalysisResult

analysis_bp = Blueprint("analysis", __name__, url_prefix="/api")


_TRUE_VALUES = {"1", "true", "yes"}


@analysis_bp.route("/analysis", methods=["GET"])
def list_analysis():
    query = AnalysisResult.query

    threat_level = request.args.get("threat_level")
    if threat_level:
        query = query.filter_by(threat_level=threat_level)

    threat_detected = request.args.get("threat_detected")
    if threat_detected is not None:
        query = query.filter_by(threat_detected=threat_detected.lower() in _TRUE_VALUES)

    limit, offset = parse_pagination(request.args)
    total = query.count()
    results = query.order_by(AnalysisResult.analyzed_at.desc(), AnalysisResult.id.desc()).offset(offset).limit(limit).all()

    include_event = request.args.get("include_event", "").lower() in _TRUE_VALUES

    return jsonify(
        {
            "total": total,
            "limit": limit,
            "offset": offset,
            "analysis_results": [result.to_dict(include_event=include_event) for result in results],
        }
    )


@analysis_bp.route("/ai/status", methods=["GET"])
def ai_status():
    api_key = current_app.config.get("GEMINI_API_KEY", "")
    model = current_app.config.get("GEMINI_MODEL", "gemini-2.5-flash")

    if not api_key:
        return jsonify({"status": "unconfigured", "model": model, "message": "GEMINI_API_KEY not set"})

    ai_count = AnalysisResult.query.filter(AnalysisResult.confidence_score.isnot(None)).count()
    total_count = AnalysisResult.query.count()
    missed_count = (
        AnalysisResult.query
        .filter_by(threat_detected=True)
        .filter(AnalysisResult.confidence_score.is_(None))
        .count()
    )

    return jsonify({
        "status": "configured",
        "model": model,
        "ai_analyzed_count": ai_count,
        "total_analyzed_count": total_count,
        "rule_based_count": total_count - ai_count,
        "threats_pending_ai": missed_count,
    })


@analysis_bp.route("/clear-data", methods=["POST"])
def clear_data():
    """Delete all alerts, analysis_results, and events from the database."""
    from app.models import Alert, AnalysisResult, Event
    try:
        Alert.query.delete(synchronize_session=False)
        AnalysisResult.query.delete(synchronize_session=False)
        Event.query.delete(synchronize_session=False)
        db.session.commit()
        current_app.logger.info("All alerts, analysis results, and events cleared by user")
        return jsonify({"status": "ok"})
    except Exception as e:
        db.session.rollback()
        current_app.logger.error("Failed to clear data: %s", e)
        return jsonify({"status": "error", "message": str(e)}), 500


@analysis_bp.route("/ai/reanalyze", methods=["POST"])
def reanalyze_missed():
    """Trigger AI re-analysis on all threat events that previously fell back to rule-based."""
    from app.services.analysis_service import reanalyze_all_missed
    results = reanalyze_all_missed()
    current_app.logger.info(
        "Re-analysis run: upgraded=%d skipped=%d failed=%d",
        results["upgraded"], results["skipped"], results["failed"],
    )
    return jsonify(results)
