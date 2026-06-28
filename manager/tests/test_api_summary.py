from datetime import datetime, timedelta, timezone

from tests.factories import make_agent, make_alert, make_analysis, make_event

BASE_TIME = datetime(2026, 6, 20, 10, 0, 0, tzinfo=timezone.utc)


def test_summary_on_empty_database(client):
    response = client.get("/api/summary")
    assert response.status_code == 200

    data = response.get_json()
    assert data["agents"] == {"total": 0, "online": 0, "offline": 0}
    assert data["events"] == {"total": 0, "last_24h": 0}
    assert data["threat_levels"] == {"none": 0, "low": 0, "medium": 0, "high": 0, "critical": 0}
    assert data["alerts"] == {"total": 0, "sent": 0, "failed": 0}


def test_summary_reflects_agents_events_threats_and_alerts(client, app):
    online_agent = make_agent(agent_id="agent-online", status="online")
    make_agent(agent_id="agent-offline", status="offline")

    benign_event = make_event(online_agent, "auth", "Accepted password for alice", BASE_TIME, "1")
    make_analysis(benign_event, threat_detected=False, threat_level="none")

    critical_event = make_event(online_agent, "file_integrity", "Modified file: /etc/shadow", BASE_TIME, "2")
    critical_analysis = make_analysis(critical_event, threat_detected=True, threat_level="critical")
    make_alert(critical_analysis, status="sent", sent_at=BASE_TIME)
    make_alert(critical_analysis, recipient="soc@example.com", status="failed", sent_at=None)

    old_event = make_event(
        online_agent, "auth", "Accepted password for bob", BASE_TIME - timedelta(days=2), "3"
    )
    make_analysis(old_event, threat_detected=False, threat_level="none")

    response = client.get("/api/summary")
    data = response.get_json()

    assert data["agents"] == {"total": 2, "online": 1, "offline": 1}
    assert data["events"]["total"] == 3
    assert data["threat_levels"]["critical"] == 1
    assert data["threat_levels"]["none"] == 2
    assert data["alerts"] == {"total": 2, "sent": 1, "failed": 1}
