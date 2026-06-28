"""Decides whether an analysis result warrants an alert, sends it, and
records delivery history per docs/database.md.
"""

from datetime import datetime, timezone

from flask import current_app

from app.alerts.email_sender import EmailDeliveryError, send_email
from app.alerts.email_template import build_body, build_subject
from app.constants import THREAT_LEVEL_ORDER
from app.extensions import db
from app.models import Alert


def maybe_send_alert(analysis, event, agent):
    """Send and record an email alert if the analysis crosses the configured threshold."""
    if not analysis.threat_detected or not _meets_threshold(analysis.threat_level):
        return []

    recipients = _recipients()
    if not recipients:
        current_app.logger.warning(
            "Threat detected (%s) but no ALERT_RECIPIENTS configured; skipping alert", analysis.threat_level
        )
        return []

    subject = build_subject(analysis, agent)
    body = build_body(analysis, event, agent)

    return [_send_and_record(analysis, recipient, subject, body) for recipient in recipients]


def _meets_threshold(threat_level):
    minimum = current_app.config.get("ALERT_MIN_THREAT_LEVEL", "high")
    return THREAT_LEVEL_ORDER.index(threat_level) >= THREAT_LEVEL_ORDER.index(minimum)


def _send_and_record(analysis, recipient, subject, body):
    try:
        send_email(recipient, subject, body)
        status = "sent"
    except EmailDeliveryError as exc:
        current_app.logger.error("Alert email to %s failed: %s", recipient, exc)
        status = "failed"

    alert = Alert(
        analysis_id=analysis.id,
        alert_type="email",
        recipient=recipient,
        status=status,
        sent_at=datetime.now(timezone.utc) if status == "sent" else None,
    )
    db.session.add(alert)
    db.session.commit()
    return alert


def _recipients():
    raw = current_app.config.get("ALERT_RECIPIENTS", "")
    return [recipient.strip() for recipient in raw.split(",") if recipient.strip()]
