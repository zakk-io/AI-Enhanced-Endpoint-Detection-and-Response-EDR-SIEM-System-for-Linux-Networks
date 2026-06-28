"""Line-delimited JSON TCP receiver for endpoint agent events, per docs/protocol.md.

Each connection is handled on its own thread. Every line is expected to
be one complete JSON object terminated by a newline; the manager writes
back one JSON response line per message received.
"""

import json
import socketserver
import threading


class _EventRequestHandler(socketserver.StreamRequestHandler):
    def handle(self):
        app = self.server.flask_app
        client = f"{self.client_address[0]}:{self.client_address[1]}"
        app.logger.info("TCP connection opened: %s", client)

        for raw_line in self.rfile:
            line = raw_line.decode("utf-8", errors="replace").strip()
            if not line:
                continue

            response = self._process_line(app, line)
            self.wfile.write((json.dumps(response) + "\n").encode("utf-8"))

        app.logger.info("TCP connection closed: %s", client)

    @staticmethod
    def _process_line(app, line):
        from app.services.ingestion_service import ingest_event

        try:
            payload = json.loads(line)
        except json.JSONDecodeError:
            app.logger.warning("Rejected non-JSON line from TCP client")
            return {"status": "error", "reason": "invalid JSON"}

        with app.app_context():
            return ingest_event(payload)


class TCPReceiverServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, host, port, flask_app):
        super().__init__((host, port), _EventRequestHandler)
        self.flask_app = flask_app


def start_tcp_server(app):
    """Create, bind, and start the TCP receiver in a background thread."""
    server = TCPReceiverServer(app.config["TCP_HOST"], app.config["TCP_PORT"], app)
    thread = threading.Thread(target=server.serve_forever, name="tcp-receiver", daemon=True)
    thread.start()
    app.logger.info("TCP receiver listening on %s:%s", *server.server_address)
    return server
