"""Configuration management for the Central Manager.

Settings are read from environment variables (see .env.example) with
sane development defaults so the app runs out of the box.
"""

import os
from pathlib import Path

from dotenv import load_dotenv
from sqlalchemy.pool import StaticPool

BASE_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BASE_DIR / ".env")

DEFAULT_LOG_SOURCES = (
    "/var/log/auth.log,/var/log/secure,/var/log/syslog,/var/log/messages,"
    "shell_history,file_integrity"
)

DEFAULT_LOG_SOURCE_EVENT_TYPES = {
    "/var/log/auth.log": "auth",
    "/var/log/secure": "auth",
    "/var/log/syslog": "system",
    "/var/log/messages": "system",
    "shell_history": "shell_command",
    "file_integrity": "file_integrity",
}


def _build_log_source_event_types():
    """Merge DEFAULT_LOG_SOURCE_EVENT_TYPES with any LOG_SOURCE_EVENT_TYPE_OVERRIDES
    entries (comma-separated path:event_type pairs), letting a deployment
    classify non-standard log paths without a code change - the same
    flexibility ALLOWED_LOG_SOURCES already gives the allow-list.
    """
    mapping = dict(DEFAULT_LOG_SOURCE_EVENT_TYPES)
    for pair in os.environ.get("LOG_SOURCE_EVENT_TYPE_OVERRIDES", "").split(","):
        path, _, event_type = pair.strip().partition(":")
        if path and event_type:
            mapping[path] = event_type
    return mapping


class BaseConfig:
    INSTANCE_DIR = Path(os.environ.get("INSTANCE_DIR", BASE_DIR / "instance"))

    SECRET_KEY = os.environ.get("SECRET_KEY", "change-me-in-production")
    SQLALCHEMY_DATABASE_URI = os.environ.get(
        "DATABASE_URL", f"sqlite:///{INSTANCE_DIR / 'manager.db'}"
    )
    SQLALCHEMY_TRACK_MODIFICATIONS = False

    LOG_DIR = os.environ.get("LOG_DIR", str(BASE_DIR / "logs"))
    LOG_LEVEL = os.environ.get("LOG_LEVEL", "INFO")

    HOST = os.environ.get("HOST", "0.0.0.0")
    PORT = int(os.environ.get("PORT", 5000))

    TCP_HOST = os.environ.get("TCP_HOST", "0.0.0.0")
    TCP_PORT = int(os.environ.get("TCP_PORT", 9000))
    ALLOWED_LOG_SOURCES = [
        source.strip()
        for source in os.environ.get("ALLOWED_LOG_SOURCES", DEFAULT_LOG_SOURCES).split(",")
        if source.strip()
    ]
    LOG_SOURCE_EVENT_TYPES = _build_log_source_event_types()

    GEMINI_API_KEY = os.environ.get("GEMINI_API_KEY", "")
    GEMINI_MODEL = os.environ.get("GEMINI_MODEL", "gemini-2.5-flash")

    # "console" logs the email instead of sending it (safe default, no
    # credentials needed); "smtp" sends a real email via SMTP_HOST.
    ALERT_MODE = os.environ.get("ALERT_MODE", "console")
    ALERT_MIN_THREAT_LEVEL = os.environ.get("ALERT_MIN_THREAT_LEVEL", "high")
    ALERT_RECIPIENTS = os.environ.get("ALERT_RECIPIENTS", "")

    SMTP_HOST = os.environ.get("SMTP_HOST", "")
    SMTP_PORT = int(os.environ.get("SMTP_PORT", 587))
    SMTP_USERNAME = os.environ.get("SMTP_USERNAME", "")
    SMTP_PASSWORD = os.environ.get("SMTP_PASSWORD", "")

    DEBUG = False
    TESTING = False


class DevelopmentConfig(BaseConfig):
    DEBUG = True


class TestingConfig(BaseConfig):
    TESTING = True
    SQLALCHEMY_DATABASE_URI = "sqlite:///:memory:"
    # Never let a real secret from .env leak into the test run; tests that
    # need AI/alert behavior opt in explicitly via monkeypatching or app.config.
    GEMINI_API_KEY = ""
    ALERT_MODE = "console"
    ALERT_RECIPIENTS = ""
    # SQLite ":memory:" is normally one DB per connection/thread. The TCP
    # receiver tests exercise multiple threads against the same in-memory
    # DB, so force a single shared connection.
    SQLALCHEMY_ENGINE_OPTIONS = {
        "poolclass": StaticPool,
        "connect_args": {"check_same_thread": False},
    }


class ProductionConfig(BaseConfig):
    DEBUG = False


CONFIG_BY_NAME = {
    "development": DevelopmentConfig,
    "testing": TestingConfig,
    "production": ProductionConfig,
}


def get_config(name=None):
    """Resolve a config class by name, falling back to FLASK_ENV then development."""
    name = name or os.environ.get("FLASK_ENV", "development")
    return CONFIG_BY_NAME.get(name, DevelopmentConfig)
