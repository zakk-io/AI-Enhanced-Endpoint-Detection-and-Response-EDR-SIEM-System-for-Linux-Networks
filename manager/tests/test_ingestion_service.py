from app.models import Agent, Alert, AnalysisResult, Event
from app.services.ingestion_service import ingest_event

VALID_PAYLOAD = {
    "agent_id": "agent010",
    "hostname": "ubuntu-server",
    "log_source": "/var/log/auth.log",
    "timestamp": "2026-06-20T10:00:00Z",
    "message": "Failed password for root from 10.0.0.5",
}


def test_ingest_event_creates_agent_and_event(app):
    response = ingest_event(VALID_PAYLOAD)

    assert response["status"] == "ok"
    assert "event_id" in response

    agent = Agent.query.filter_by(agent_id="agent010").first()
    assert agent is not None
    assert agent.status == "online"

    event = Event.query.filter_by(event_id=response["event_id"]).first()
    assert event is not None
    assert event.agent_id == agent.id
    assert event.event_type == "auth"

    analysis = AnalysisResult.query.filter_by(event_id=event.id).first()
    assert analysis is not None
    assert analysis.threat_level in ("none", "low", "medium", "high", "critical")


def test_ingest_event_reuses_existing_agent_for_repeat_events(app):
    ingest_event(VALID_PAYLOAD)
    second_payload = dict(VALID_PAYLOAD, message="second event", timestamp="2026-06-20T10:05:00Z")
    ingest_event(second_payload)

    agents = Agent.query.filter_by(agent_id="agent010").all()
    assert len(agents) == 1

    events = Event.query.filter_by(agent_id=agents[0].id).all()
    assert len(events) == 2


def test_ingest_event_rejects_malformed_payload(app):
    response = ingest_event({"agent_id": "agent012"})

    assert response["status"] == "error"
    assert "missing required field" in response["reason"]
    assert Agent.query.filter_by(agent_id="agent012").first() is None


def test_ingest_event_does_not_alert_for_benign_event(app):
    app.config["ALERT_RECIPIENTS"] = "admin@example.com"
    ingest_event(VALID_PAYLOAD)
    assert Alert.query.count() == 0


def test_ingest_event_sends_alert_for_suspicious_event(app):
    app.config["ALERT_RECIPIENTS"] = "admin@example.com"
    response = ingest_event(
        {
            "agent_id": "agent013",
            "hostname": "ubuntu-server",
            "log_source": "file_integrity",
            "timestamp": "2026-06-20T10:00:00Z",
            "message": "Modified file: /etc/shadow",
        }
    )

    event = Event.query.filter_by(event_id=response["event_id"]).first()
    alert = Alert.query.filter_by(analysis_id=AnalysisResult.query.filter_by(event_id=event.id).first().id).first()

    assert alert is not None
    assert alert.recipient == "admin@example.com"
    assert alert.status == "sent"
