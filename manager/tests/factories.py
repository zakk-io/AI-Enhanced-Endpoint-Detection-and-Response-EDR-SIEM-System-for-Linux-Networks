"""Small helpers for building Agent/Event/AnalysisResult/Alert rows directly in tests."""

from app.extensions import db
from app.models import Agent, Alert, AnalysisResult, Event


def make_agent(agent_id="agent-x", hostname="host-x", status=None):
    agent = Agent(agent_id=agent_id, hostname=hostname)
    if status is not None:
        agent.status = status
    db.session.add(agent)
    db.session.commit()
    return agent


def make_event(agent, event_type, message, when, event_id_suffix):
    event = Event(
        event_id=f"evt-{event_id_suffix}",
        agent_id=agent.id,
        event_type=event_type,
        raw_message=message,
        created_at=when,
    )
    db.session.add(event)
    db.session.commit()
    return event


def make_analysis(event, threat_detected=True, threat_level="high", **overrides):
    fields = {
        "threat_detected": threat_detected,
        "threat_level": threat_level,
        "analysis_summary": "test summary",
        "analyzed_at": event.created_at,
    }
    fields.update(overrides)
    analysis = AnalysisResult(event_id=event.id, **fields)
    db.session.add(analysis)
    db.session.commit()
    return analysis


def make_alert(analysis, recipient="admin@example.com", status="sent", sent_at=None, **overrides):
    fields = {"alert_type": "email", "recipient": recipient, "status": status, "sent_at": sent_at}
    fields.update(overrides)
    alert = Alert(analysis_id=analysis.id, **fields)
    db.session.add(alert)
    db.session.commit()
    return alert
