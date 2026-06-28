"""Application factory for the Central Manager."""

from flask import Flask

from app.api.agents import agents_bp
from app.api.alerts import alerts_bp
from app.api.analysis import analysis_bp
from app.api.events import events_bp
from app.api.health import health_bp
from app.api.summary import summary_bp
from app.auth import auth_bp
from app.dashboard import dashboard_bp
from app.extensions import db, migrate
from app.logging_config import configure_logging
from config.config import get_config


def create_app(config_name=None):
    app = Flask(__name__)
    app.config.from_object(get_config(config_name))

    app.config["INSTANCE_DIR"].mkdir(parents=True, exist_ok=True)

    configure_logging(app)

    db.init_app(app)
    from app import models  # noqa: F401  (registers models with SQLAlchemy metadata)

    migrate.init_app(app, db)

    app.register_blueprint(auth_bp)
    app.register_blueprint(health_bp)
    app.register_blueprint(summary_bp)
    app.register_blueprint(events_bp)
    app.register_blueprint(analysis_bp)
    app.register_blueprint(alerts_bp)
    app.register_blueprint(agents_bp)
    app.register_blueprint(dashboard_bp)

    app.logger.info("Central Manager application created (config=%s)", config_name or "development")
    return app
