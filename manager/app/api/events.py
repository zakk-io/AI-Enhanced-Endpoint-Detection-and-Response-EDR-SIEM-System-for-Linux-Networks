"""List and inspect stored events, with optional filtering, for the dashboard."""

from flask import Blueprint, jsonify, request

from app.api.pagination import parse_pagination
from app.models import Agent, AnalysisResult, Event

events_bp = Blueprint("events", __name__, url_prefix="/api")


@events_bp.route("/events", methods=["GET"])
def list_events():
    query = Event.query

    agent_id = request.args.get("agent_id")
    if agent_id:
        # filter() with an explicit column, not filter_by(), since
        # filter_by() targets whichever entity was last joined (Agent
        # here) - any filter_by() after this one would silently apply
        # to Agent too, not Event, if we used it here.
        query = query.join(Event.agent).filter(Agent.agent_id == agent_id)

    event_type = request.args.get("event_type")
    if event_type:
        query = query.filter(Event.event_type == event_type)

    threat_level = request.args.get("threat_level")
    if threat_level:
        query = query.join(Event.analysis_result).filter(AnalysisResult.threat_level == threat_level)

    limit, offset = parse_pagination(request.args)
    total = query.count()
    events = query.order_by(Event.created_at.desc(), Event.id.desc()).offset(offset).limit(limit).all()

    include_analysis = request.args.get("include_analysis", "").lower() in ("1", "true", "yes")

    return jsonify(
        {
            "total": total,
            "limit": limit,
            "offset": offset,
            "events": [event.to_dict(include_analysis=include_analysis) for event in events],
        }
    )


@events_bp.route("/events/<event_id>", methods=["GET"])
def get_event(event_id):
    event = Event.query.filter_by(event_id=event_id).first()
    if event is None:
        return jsonify({"status": "error", "reason": "event not found"}), 404

    return jsonify(event.to_dict(include_analysis=True))
