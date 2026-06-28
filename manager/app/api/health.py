"""Health check endpoint used to verify the manager and its DB connection are up."""

from datetime import datetime, timezone

from flask import Blueprint, current_app, jsonify
from sqlalchemy import text

from app.extensions import db

health_bp = Blueprint("health", __name__)


@health_bp.route("/health", methods=["GET"])
def health_check():
    db_status = "ok"
    try:
        db.session.execute(text("SELECT 1"))
    except Exception as exc:
        db_status = "error"
        current_app.logger.error("Health check DB ping failed: %s", exc)

    payload = {
        "status": "ok",
        "service": "central-manager",
        "database": db_status,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }
    status_code = 200 if db_status == "ok" else 503
    return jsonify(payload), status_code
