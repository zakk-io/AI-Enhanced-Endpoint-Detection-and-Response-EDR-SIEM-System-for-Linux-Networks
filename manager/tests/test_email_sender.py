import pytest

from app.alerts import email_sender
from app.alerts.email_sender import EmailDeliveryError, send_email


def test_console_mode_does_not_raise(app):
    app.config["ALERT_MODE"] = "console"
    send_email("admin@example.com", "subject", "body")


def test_smtp_mode_raises_when_host_not_configured(app):
    app.config["ALERT_MODE"] = "smtp"
    app.config["SMTP_HOST"] = ""
    with pytest.raises(EmailDeliveryError):
        send_email("admin@example.com", "subject", "body")


def test_smtp_mode_sends_via_smtplib(app, monkeypatch):
    app.config["ALERT_MODE"] = "smtp"
    app.config["SMTP_HOST"] = "smtp.example.com"
    app.config["SMTP_PORT"] = 587
    app.config["SMTP_USERNAME"] = "alerts@example.com"
    app.config["SMTP_PASSWORD"] = "secret"

    calls = {}

    class FakeSMTP:
        def __init__(self, host, port, timeout=10):
            calls["host"] = host
            calls["port"] = port

        def __enter__(self):
            return self

        def __exit__(self, *exc_info):
            return False

        def starttls(self):
            calls["starttls"] = True

        def login(self, username, password):
            calls["login"] = (username, password)

        def send_message(self, message):
            calls["sent_to"] = message["To"]
            calls["subject"] = message["Subject"]

    monkeypatch.setattr(email_sender.smtplib, "SMTP", FakeSMTP)

    send_email("admin@example.com", "Test Subject", "Test body")

    assert calls["host"] == "smtp.example.com"
    assert calls["login"] == ("alerts@example.com", "secret")
    assert calls["sent_to"] == "admin@example.com"
    assert calls["subject"] == "Test Subject"


def test_smtp_mode_wraps_send_failures(app, monkeypatch):
    app.config["ALERT_MODE"] = "smtp"
    app.config["SMTP_HOST"] = "smtp.example.com"
    app.config["SMTP_USERNAME"] = "alerts@example.com"
    app.config["SMTP_PASSWORD"] = "secret"

    class FailingSMTP:
        def __init__(self, host, port, timeout=10):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *exc_info):
            return False

        def starttls(self):
            raise OSError("connection refused")

    monkeypatch.setattr(email_sender.smtplib, "SMTP", FailingSMTP)

    with pytest.raises(EmailDeliveryError):
        send_email("admin@example.com", "subject", "body")
