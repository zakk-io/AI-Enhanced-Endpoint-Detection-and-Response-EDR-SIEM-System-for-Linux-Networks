"""Agent model: endpoint identity and activity tracking."""

from datetime import datetime, timezone

from app.extensions import db


class Agent(db.Model):
    __tablename__ = "agents"

    id = db.Column(db.Integer, primary_key=True)
    agent_id = db.Column(db.String(64), unique=True, nullable=False, index=True)
    hostname = db.Column(db.String(255), nullable=False)
    ip_address = db.Column(db.String(45), nullable=True)
    first_seen = db.Column(db.DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)
    last_seen = db.Column(
        db.DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
    status = db.Column(db.String(20), default="unknown", nullable=False)

    events = db.relationship("Event", back_populates="agent", cascade="all, delete-orphan")

    def __repr__(self):
        return f"<Agent {self.agent_id} ({self.hostname})>"

    def to_dict(self):
        return {
            "id": self.id,
            "agent_id": self.agent_id,
            "hostname": self.hostname,
            "ip_address": self.ip_address,
            "first_seen": self.first_seen.isoformat() if self.first_seen else None,
            "last_seen": self.last_seen.isoformat() if self.last_seen else None,
            "status": self.status,
        }
