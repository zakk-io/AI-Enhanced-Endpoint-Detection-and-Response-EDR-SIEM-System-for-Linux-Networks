"""List agents, with optional filtering, for the dashboard.

Not one of the four deliverables Milestone 7 listed (summary, events,
analysis, alerts), but a small, consistent addition once the dashboard
needed a real per-agent view rather than just aggregate counts.
"""

from flask import Blueprint, jsonify, request

from app.api.pagination import parse_pagination
from app.models import Agent

agents_bp = Blueprint("agents", __name__, url_prefix="/api")


@agents_bp.route("/agents", methods=["GET"])
def list_agents():
    query = Agent.query

    status = request.args.get("status")
    if status:
        query = query.filter_by(status=status)

    limit, offset = parse_pagination(request.args)
    total = query.count()
    agents = query.order_by(Agent.last_seen.desc(), Agent.id.desc()).offset(offset).limit(limit).all()

    return jsonify(
        {
            "total": total,
            "limit": limit,
            "offset": offset,
            "agents": [agent.to_dict() for agent in agents],
        }
    )
