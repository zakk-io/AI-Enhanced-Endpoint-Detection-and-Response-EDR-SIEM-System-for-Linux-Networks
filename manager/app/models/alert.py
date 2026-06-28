"""Alert model: alert delivery history for an analysis result."""

from app.extensions import db


class Alert(db.Model):
    __tablename__ = "alerts"

    id = db.Column(db.Integer, primary_key=True)
    analysis_id = db.Column(db.Integer, db.ForeignKey("analysis_results.id"), nullable=False, index=True)
    alert_type = db.Column(db.String(32), nullable=False)
    recipient = db.Column(db.String(255), nullable=False)
    status = db.Column(db.String(20), default="pending", nullable=False)
    sent_at = db.Column(db.DateTime(timezone=True), nullable=True, index=True)

    analysis_result = db.relationship("AnalysisResult", back_populates="alerts")

    def __repr__(self):
        return f"<Alert {self.alert_type} to={self.recipient} status={self.status}>"

    def to_dict(self):
        return {
            "id": self.id,
            "analysis_id": self.analysis_id,
            "alert_type": self.alert_type,
            "recipient": self.recipient,
            "status": self.status,
            "sent_at": self.sent_at.isoformat() if self.sent_at else None,
            "event": self._event_context(),
        }

    def _event_context(self):
        analysis = self.analysis_result
        if analysis is None or analysis.event is None:
            return None
        event = analysis.event
        return {
            "event_id": event.event_id,
            "agent_id": event.agent.agent_id if event.agent else None,
            "hostname": event.agent.hostname if event.agent else None,
            "threat_level": analysis.threat_level,
        }
