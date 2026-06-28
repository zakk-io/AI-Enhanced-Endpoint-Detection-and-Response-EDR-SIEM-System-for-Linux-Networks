from datetime import datetime, timezone

from tests.factories import make_agent, make_alert, make_analysis, make_event

BASE_TIME = datetime(2026, 6, 20, 10, 0, 0, tzinfo=timezone.utc)


def test_list_alerts_filters_by_status(client, app):
    agent = make_agent()
    event = make_event(agent, "file_integrity", "Modified file: /etc/shadow", BASE_TIME, "1")
    analysis = make_analysis(event, threat_detected=True, threat_level="critical")
    make_alert(analysis, recipient="ok@example.com", status="sent", sent_at=BASE_TIME)
    make_alert(analysis, recipient="bad@example.com", status="failed", sent_at=None)

    response = client.get("/api/alerts?status=failed")
    data = response.get_json()

    assert data["total"] == 1
    assert data["alerts"][0]["recipient"] == "bad@example.com"
    assert data["alerts"][0]["sent_at"] is None


def test_list_alerts_filters_by_alert_type(client, app):
    agent = make_agent()
    event = make_event(agent, "file_integrity", "Modified file: /etc/shadow", BASE_TIME, "1")
    analysis = make_analysis(event, threat_detected=True, threat_level="critical")
    make_alert(analysis, alert_type="email", status="sent", sent_at=BASE_TIME)

    response = client.get("/api/alerts?alert_type=email")
    data = response.get_json()

    assert data["total"] == 1
    assert data["alerts"][0]["alert_type"] == "email"


def test_list_alerts_orders_newest_first(client, app):
    agent = make_agent()
    event = make_event(agent, "file_integrity", "Modified file: /etc/shadow", BASE_TIME, "1")
    analysis = make_analysis(event, threat_detected=True, threat_level="critical")
    first = make_alert(analysis, recipient="first@example.com", status="sent", sent_at=BASE_TIME)
    second = make_alert(analysis, recipient="second@example.com", status="sent", sent_at=BASE_TIME)

    response = client.get("/api/alerts")
    data = response.get_json()

    assert [a["id"] for a in data["alerts"]] == [second.id, first.id]


def test_alert_includes_triggering_event_context(client, app):
    agent = make_agent(agent_id="agent-ctx", hostname="db-01")
    event = make_event(agent, "file_integrity", "Modified file: /etc/shadow", BASE_TIME, "1")
    analysis = make_analysis(event, threat_detected=True, threat_level="critical")
    make_alert(analysis, status="sent", sent_at=BASE_TIME)

    response = client.get("/api/alerts")
    data = response.get_json()

    context = data["alerts"][0]["event"]
    assert context["event_id"] == event.event_id
    assert context["agent_id"] == "agent-ctx"
    assert context["hostname"] == "db-01"
    assert context["threat_level"] == "critical"
