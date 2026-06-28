import json
import socket

import pytest

from app import create_app
from app.extensions import db
from app.workers.tcp_server import start_tcp_server


@pytest.fixture()
def tcp_app():
    flask_app = create_app("testing")
    flask_app.config["TCP_HOST"] = "127.0.0.1"
    flask_app.config["TCP_PORT"] = 0  # let the OS pick a free port

    with flask_app.app_context():
        db.create_all()
        server = start_tcp_server(flask_app)
        yield flask_app, server
        server.shutdown()
        server.server_close()
        db.drop_all()


def _send_line(port, raw_bytes):
    with socket.create_connection(("127.0.0.1", port), timeout=2) as sock:
        sock.sendall(raw_bytes)
        sock.settimeout(2)
        data = sock.recv(4096)
    return json.loads(data.decode("utf-8").strip())


def test_tcp_server_accepts_and_stores_valid_event(tcp_app):
    flask_app, server = tcp_app
    port = server.server_address[1]

    payload = {
        "agent_id": "tcp-agent-1",
        "hostname": "ubuntu-server",
        "log_source": "/var/log/auth.log",
        "timestamp": "2026-06-20T10:00:00Z",
        "message": "Failed password for root from 10.0.0.5",
    }
    response = _send_line(port, (json.dumps(payload) + "\n").encode("utf-8"))

    assert response["status"] == "ok"
    with flask_app.app_context():
        from app.models import Event

        assert Event.query.filter_by(event_id=response["event_id"]).first() is not None


def test_tcp_server_rejects_malformed_json(tcp_app):
    _, server = tcp_app
    port = server.server_address[1]

    response = _send_line(port, b"not valid json\n")
    assert response["status"] == "error"
    assert response["reason"] == "invalid JSON"


def test_tcp_server_rejects_missing_required_field(tcp_app):
    _, server = tcp_app
    port = server.server_address[1]

    payload = {"agent_id": "tcp-agent-2", "hostname": "ubuntu-server"}
    response = _send_line(port, (json.dumps(payload) + "\n").encode("utf-8"))

    assert response["status"] == "error"
    assert "missing required field" in response["reason"]
