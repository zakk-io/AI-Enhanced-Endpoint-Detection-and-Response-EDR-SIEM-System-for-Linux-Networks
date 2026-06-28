def test_health_check_returns_ok(client):
    response = client.get("/health")
    assert response.status_code == 200

    payload = response.get_json()
    assert payload["status"] == "ok"
    assert payload["service"] == "central-manager"
    assert payload["database"] == "ok"
    assert "timestamp" in payload
