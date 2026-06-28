"""Database models package.

Exposes the shared db instance plus all SQLAlchemy models, so
importing app.models registers every model's metadata with db
(required for db.create_all() and Alembic autogeneration).
"""

from app.extensions import db
from app.models.agent import Agent
from app.models.alert import Alert
from app.models.analysis_result import AnalysisResult
from app.models.event import Event

__all__ = ["db", "Agent", "Event", "AnalysisResult", "Alert"]
