"""API blueprints package: health check plus the read-only dashboard APIs.

health.py             - liveness/readiness check (no /api prefix)
summary.py            - GET /api/summary       agent/event/threat/alert counts
events.py             - GET /api/events[, /<event_id>]
analysis.py           - GET /api/analysis
alerts.py             - GET /api/alerts
agents.py             - GET /api/agents        added when the dashboard
                          needed a per-agent view beyond aggregate counts
"""
