"""Alerting package: email delivery and templates for confirmed threats.

email_sender.send_email() delivers (or, in console mode, logs) one
email. email_template builds the subject/body from an AnalysisResult.
app.services.alert_service decides whether a result crosses the alert
threshold and records delivery history as Alert rows.
"""
