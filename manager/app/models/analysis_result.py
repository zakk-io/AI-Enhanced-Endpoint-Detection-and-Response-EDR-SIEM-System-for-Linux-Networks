"""AnalysisResult model: rule-based or AI analysis output for an event."""

from datetime import datetime, timezone

from app.extensions import db


class AnalysisResult(db.Model):
    __tablename__ = "analysis_results"

    id = db.Column(db.Integer, primary_key=True)
    event_id = db.Column(db.Integer, db.ForeignKey("events.id"), unique=True, nullable=False, index=True)
    threat_detected = db.Column(db.Boolean, default=False, nullable=False)
    threat_level = db.Column(db.String(20), nullable=True, index=True)
    confidence_score = db.Column(db.Float, nullable=True)
    analysis_summary = db.Column(db.Text, nullable=True)
    recommended_action = db.Column(db.Text, nullable=True)
    analyzed_at = db.Column(
        db.DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False
    )

    event = db.relationship("Event", back_populates="analysis_result")
    alerts = db.relationship("Alert", back_populates="analysis_result", cascade="all, delete-orphan")

    def __repr__(self):
        return f"<AnalysisResult event_id={self.event_id} level={self.threat_level}>"

    def to_dict(self, include_event=False):
        data = {
            "id": self.id,
            "event_id": self.event_id,
            "threat_detected": self.threat_detected,
            "threat_level": self.threat_level,
            "confidence_score": self.confidence_score,
            "analysis_summary": self.analysis_summary,
            "recommended_action": self.recommended_action,
            "analyzed_at": self.analyzed_at.isoformat() if self.analyzed_at else None,
            "is_ai_analyzed": self.confidence_score is not None,
        }
        if include_event:
            data["event"] = self._event_summary()
        return data

    def _event_summary(self):
        if self.event is None:
            return None
        return {
            "event_id": self.event.event_id,
            "event_type": self.event.event_type,
            "raw_message": self.event.raw_message,
            "agent_id": self.event.agent.agent_id if self.event.agent else None,
            "hostname": self.event.agent.hostname if self.event.agent else None,
        }
