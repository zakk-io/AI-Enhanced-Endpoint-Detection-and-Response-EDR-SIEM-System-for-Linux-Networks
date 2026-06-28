"""List alert delivery history, with optional filtering, for the dashboard."""

from flask import Blueprint, jsonify, request

from app.api.pagination import parse_pagination
from app.models import Alert

alerts_bp = Blueprint("alerts", __name__, url_prefix="/api")


@alerts_bp.route("/alerts", methods=["GET"])
def list_alerts():
    query = Alert.query

    status = request.args.get("status")
    if status:
        query = query.filter_by(status=status)

    alert_type = request.args.get("alert_type")
    if alert_type:
        query = query.filter_by(alert_type=alert_type)

    limit, offset = parse_pagination(request.args)
    total = query.count()
    # sent_at can be null for failed deliveries, so order by id (insertion order) instead.
    alerts = query.order_by(Alert.id.desc()).offset(offset).limit(limit).all()

    return jsonify(
        {
            "total": total,
            "limit": limit,
            "offset": offset,
            "alerts": [alert.to_dict() for alert in alerts],
        }
    )
