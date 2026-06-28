"""Shared Flask extension instances.

Kept separate from app/__init__.py to avoid circular imports between
the app factory and modules (models, blueprints) that need to import
the same extension objects.
"""

from flask_migrate import Migrate
from flask_sqlalchemy import SQLAlchemy

db = SQLAlchemy()
migrate = Migrate()
