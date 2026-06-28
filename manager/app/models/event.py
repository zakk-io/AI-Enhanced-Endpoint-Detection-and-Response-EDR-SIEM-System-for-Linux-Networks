"""Event model: every log event received from an agent."""

import json
from datetime import datetime, timezone

from app.extensions import db


class Event(db.Model):
    __tablename__ = "events"

    id = db.Column(db.Integer, primary_key=True)
    event_id = db.Column(db.String(64), unique=True, nullable=False, index=True)
    agent_id = db.Column(db.Integer, db.ForeignKey("agents.id"), nullable=False, index=True)
    event_type = db.Column(db.String(64), nullable=False, index=True)
    severity_hint = db.Column(db.String(20), nullable=True)
    raw_message = db.Column(db.Text, nullable=False)
    parsed_message = db.Column(db.Text, nullable=True)
    created_at = db.Column(
        db.DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False, index=True
    )

    agent = db.relationship("Agent", back_populates="events")
    analysis_result = db.relationship(
        "AnalysisResult", back_populates="event", uselist=False, cascade="all, delete-orphan"
    )

    def __repr__(self):
        return f"<Event {self.event_id} type={self.event_type}>"

    def to_dict(self, include_agent=True, include_analysis=False):
        data = {
            "id": self.id,
            "event_id": self.event_id,
            "event_type": self.event_type,
            "severity_hint": self.severity_hint,
            "raw_message": self.raw_message,
            "parsed_message": self._parsed_message_dict(),
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }
        if include_agent:
            data["agent"] = {"agent_id": self.agent.agent_id, "hostname": self.agent.hostname}
        if include_analysis:
            data["analysis"] = self.analysis_result.to_dict() if self.analysis_result else None
        return data

    def _parsed_message_dict(self):
        if not self.parsed_message:
            return None
        try:
            return json.loads(self.parsed_message)
        except (TypeError, ValueError):
            return self.parsed_message
