"""Dashboard summary: agent status, event volume, threat levels, alert delivery."""

from datetime import datetime, timedelta, timezone

from flask import Blueprint, jsonify

from app.constants import THREAT_LEVEL_ORDER
from app.models import Agent, Alert, AnalysisResult, Event

summary_bp = Blueprint("summary", __name__, url_prefix="/api")


@summary_bp.route("/summary", methods=["GET"])
def get_summary():
    total_agents = Agent.query.count()
    online_agents = Agent.query.filter_by(status="online").count()

    total_events = Event.query.count()
    last_24h_cutoff = datetime.now(timezone.utc) - timedelta(hours=24)
    events_last_24h = Event.query.filter(Event.created_at >= last_24h_cutoff).count()

    threat_levels = {
        level: AnalysisResult.query.filter_by(threat_level=level).count() for level in THREAT_LEVEL_ORDER
    }

    total_alerts = Alert.query.count()
    alerts_sent = Alert.query.filter_by(status="sent").count()
    alerts_failed = Alert.query.filter_by(status="failed").count()

    return jsonify(
        {
            "agents": {
                "total": total_agents,
                "online": online_agents,
                "offline": total_agents - online_agents,
            },
            "events": {
                "total": total_events,
                "last_24h": events_last_24h,
            },
            "threat_levels": threat_levels,
            "alerts": {
                "total": total_alerts,
                "sent": alerts_sent,
                "failed": alerts_failed,
            },
        }
    )
