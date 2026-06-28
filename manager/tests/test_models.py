from datetime import datetime, timezone

from app.extensions import db
from app.models import Agent, Alert, AnalysisResult, Event


def test_agent_can_be_inserted_and_queried(app):
    agent = Agent(agent_id="agent001", hostname="ubuntu-server", ip_address="192.168.1.100")
    db.session.add(agent)
    db.session.commit()

    fetched = Agent.query.filter_by(agent_id="agent001").first()
    assert fetched is not None
    assert fetched.hostname == "ubuntu-server"
    assert fetched.status == "unknown"
    assert fetched.first_seen is not None


def test_event_belongs_to_agent(app):
    agent = Agent(agent_id="agent002", hostname="web-01")
    db.session.add(agent)
    db.session.commit()

    event = Event(
        event_id="evt-1",
        agent_id=agent.id,
        event_type="auth_failure",
        raw_message="Failed password for root from 10.0.0.5",
    )
    db.session.add(event)
    db.session.commit()

    fetched = Event.query.filter_by(event_id="evt-1").first()
    assert fetched.agent.agent_id == "agent002"
    assert agent.events[0].event_id == "evt-1"


def test_analysis_result_and_alert_chain(app):
    agent = Agent(agent_id="agent003", hostname="db-01")
    db.session.add(agent)
    db.session.commit()

    event = Event(
        event_id="evt-2",
        agent_id=agent.id,
        event_type="ssh_bruteforce",
        raw_message="5 failed SSH logins in 60s",
    )
    db.session.add(event)
    db.session.commit()

    analysis = AnalysisResult(
        event_id=event.id,
        threat_detected=True,
        threat_level="high",
        confidence_score=0.92,
        analysis_summary="Repeated SSH failures consistent with brute force.",
        recommended_action="Block source IP and notify admin.",
    )
    db.session.add(analysis)
    db.session.commit()

    alert = Alert(
        analysis_id=analysis.id,
        alert_type="email",
        recipient="admin@example.com",
        status="sent",
        sent_at=datetime.now(timezone.utc),
    )
    db.session.add(alert)
    db.session.commit()

    fetched_event = Event.query.filter_by(event_id="evt-2").first()
    assert fetched_event.analysis_result.threat_level == "high"
    assert fetched_event.analysis_result.alerts[0].recipient == "admin@example.com"
    assert fetched_event.analysis_result.alerts[0].status == "sent"
