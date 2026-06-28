"""Sends alert emails via SMTP, or logs them in console mode for local testing.

ALERT_MODE=console (default) requires no credentials and always "delivers"
by writing the email to the log - useful for development and demos.
ALERT_MODE=smtp sends a real email through SMTP_HOST.
"""

import smtplib
from email.message import EmailMessage

from flask import current_app


class EmailDeliveryError(Exception):
    """Raised when an alert email cannot be sent."""


def send_email(recipient, subject, body):
    mode = current_app.config.get("ALERT_MODE", "console")

    if mode == "console":
        current_app.logger.info("[console-mode email] to=%s subject=%s\n%s", recipient, subject, body)
        return

    _send_via_smtp(recipient, subject, body)


def _send_via_smtp(recipient, subject, body):
    host = current_app.config.get("SMTP_HOST")
    port = current_app.config.get("SMTP_PORT", 587)
    username = current_app.config.get("SMTP_USERNAME")
    password = current_app.config.get("SMTP_PASSWORD")

    if not host or not username:
        raise EmailDeliveryError("SMTP_HOST and SMTP_USERNAME must be configured for ALERT_MODE=smtp")

    message = EmailMessage()
    message["Subject"] = subject
    message["From"] = username
    message["To"] = recipient
    message.set_content(body)

    try:
        with smtplib.SMTP(host, port, timeout=10) as server:
            server.starttls()
            server.login(username, password)
            server.send_message(message)
    except Exception as exc:
        # Any SMTP failure (connection, auth, recipient refused, etc.) is
        # routed through one error type for a single caller-side handling path.
        raise EmailDeliveryError(f"Failed to send alert email: {exc}") from exc
