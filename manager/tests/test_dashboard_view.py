def test_dashboard_page_renders(client):
    response = client.get("/dashboard")
    assert response.status_code == 200
    assert b"Sentry Board" in response.data
    assert b"dashboard.js" in response.data
    assert b"dashboard.css" in response.data


def test_root_also_renders_dashboard(client):
    response = client.get("/")
    assert response.status_code == 200
    assert b"Sentry Board" in response.data


def test_dashboard_static_assets_are_served(client):
    css_response = client.get("/static/css/dashboard.css")
    js_response = client.get("/static/js/dashboard.js")
    assert css_response.status_code == 200
    assert js_response.status_code == 200
    assert b"refreshAll" in js_response.data
