"""Builds the structured-analysis prompt sent to Gemini for a suspicious event batch."""

import json

RESPONSE_SCHEMA_HINT = {
    "threat_detected": "boolean",
    "threat_level": "one of: low, medium, high, critical",
    "confidence_score": "number between 0 and 1",
    "analysis_summary": "string, 1-3 sentences",
    "recommended_action": "string, 1-2 sentences",
}

SYSTEM_INSTRUCTIONS = (
    "You are a senior Linux security analyst reviewing endpoint log events "
    "that a rule engine has already flagged as suspicious. Assess the real "
    "threat level and respond with ONLY a single JSON object matching this "
    "exact schema, no markdown formatting, no commentary:\n"
    f"{json.dumps(RESPONSE_SCHEMA_HINT, indent=2)}"
)


def build_prompt(events, rule_verdict):
    """events: list of Event rows for the same agent providing context for the batch."""
    event_lines = "\n".join(
        f"- [{event.created_at.isoformat()}] agent={event.agent.agent_id} "
        f'type={event.event_type} severity_hint={event.severity_hint or "n/a"} '
        f'message="{event.raw_message}"'
        for event in events
    )

    return (
        f"{SYSTEM_INSTRUCTIONS}\n\n"
        f"Rule engine findings: {rule_verdict['summary']}\n"
        f"Matched rules: {', '.join(rule_verdict['matched_rules'])}\n\n"
        f"Event batch under review:\n{event_lines}\n"
    )
