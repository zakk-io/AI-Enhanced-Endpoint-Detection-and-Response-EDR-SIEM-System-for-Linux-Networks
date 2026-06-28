from tests.factories import make_agent


def test_list_agents_returns_all_by_default(client, app):
    make_agent(agent_id="agent-a", status="online")
    make_agent(agent_id="agent-b", status="offline")

    response = client.get("/api/agents")
    data = response.get_json()

    assert response.status_code == 200
    assert data["total"] == 2
    assert {a["agent_id"] for a in data["agents"]} == {"agent-a", "agent-b"}


def test_list_agents_filters_by_status(client, app):
    make_agent(agent_id="agent-a", status="online")
    make_agent(agent_id="agent-b", status="offline")

    response = client.get("/api/agents?status=online")
    data = response.get_json()

    assert data["total"] == 1
    assert data["agents"][0]["agent_id"] == "agent-a"


def test_list_agents_pagination(client, app):
    for i in range(3):
        make_agent(agent_id=f"agent-{i}")

    response = client.get("/api/agents?limit=2")
    data = response.get_json()

    assert data["total"] == 3
    assert data["limit"] == 2
    assert len(data["agents"]) == 2
