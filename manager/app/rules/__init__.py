"""Rule engine package: lightweight detection rules evaluated before AI analysis.

Each rule module exposes evaluate(event) -> dict|None. evaluate_event()
runs every rule and returns an aggregate verdict.
"""

from app.rules.engine import evaluate_event

__all__ = ["evaluate_event"]
