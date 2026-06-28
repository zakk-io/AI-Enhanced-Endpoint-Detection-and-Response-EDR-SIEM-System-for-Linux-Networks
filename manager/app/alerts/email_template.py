"""Builds the subject and body for an alert email."""

from flask import render_template


def build_subject(analysis, agent):
    return f"[EDR Alert] {analysis.threat_level.upper()} threat detected on {agent.hostname}"


def build_body(analysis, event, agent):
    return render_template("alert_email.txt", agent=agent, event=event, analysis=analysis)
