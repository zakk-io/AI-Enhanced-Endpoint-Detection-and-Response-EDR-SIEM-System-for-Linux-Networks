"""Entry point for running the Central Manager.

Usage:
    python run.py
or, for just the HTTP side without the TCP receiver (e.g. flask db, flask shell):
    FLASK_APP=run.py flask <command>
"""

import os

from app import create_app

app = create_app(os.environ.get("FLASK_ENV", "development"))

if __name__ == "__main__":
    from app.workers.tcp_server import start_tcp_server

    tcp_server = start_tcp_server(app)
    try:
        app.run(
            host=app.config.get("HOST", "0.0.0.0"),
            port=app.config.get("PORT", 5000),
            debug=app.config.get("DEBUG", False),
            use_reloader=False,
        )
    finally:
        tcp_server.shutdown()
        tcp_server.server_close()
