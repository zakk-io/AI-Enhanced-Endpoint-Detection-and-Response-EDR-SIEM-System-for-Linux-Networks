"""Coordinates validation, normalization, and storage of an incoming agent event."""

from datetime import datetime, timezone

from flask import current_app

from app.extensions import db
from app.models import Agent, Event
from app.normalizers.event_normalizer import normalize_event
from app.services.alert_service import maybe_send_alert
from app.services.analysis_service import analyze_event
from app.validators.event_validator import validate_event


def ingest_event(payload):
    """Validate, normalize, and persist one agent event. Returns a protocol response dict."""
    allowed_log_sources = current_app.config["ALLOWED_LOG_SOURCES"]
    is_valid, error = validate_event(payload, allowed_log_sources)
    if not is_valid:
        current_app.logger.warning("Rejected malformed event: %s", error)
        return {"status": "error", "reason": error}

    normalized = normalize_event(payload, current_app.config["LOG_SOURCE_EVENT_TYPES"])
    agent = _upsert_agent(payload)

    event = Event(
        event_id=normalized["event_id"],
        agent_id=agent.id,
        event_type=normalized["event_type"],
        severity_hint=normalized["severity_hint"],
        raw_message=normalized["raw_message"],
        parsed_message=normalized["parsed_message"],
        created_at=normalized["occurred_at"],
    )
    db.session.add(event)
    db.session.commit()

    analysis = analyze_event(event)
    alerts = maybe_send_alert(analysis, event, agent)

    current_app.logger.info(
        "Stored event %s from agent %s (type=%s); verdict=%s; alerts_sent=%d",
        event.event_id,
        agent.agent_id,
        event.event_type,
        analysis.threat_level,
        len(alerts),
    )
    return {"status": "ok", "event_id": event.event_id}


def _upsert_agent(payload):
    agent = Agent.query.filter_by(agent_id=payload["agent_id"]).first()
    if agent is None:
        agent = Agent(
            agent_id=payload["agent_id"],
            hostname=payload["hostname"],
            ip_address=payload.get("ip_address"),
            status="online",
        )
        db.session.add(agent)
        db.session.flush()
        return agent

    agent.hostname = payload["hostname"]
    if payload.get("ip_address"):
        agent.ip_address = payload["ip_address"]
    agent.last_seen = datetime.now(timezone.utc)
    agent.status = "online"
    return agent
