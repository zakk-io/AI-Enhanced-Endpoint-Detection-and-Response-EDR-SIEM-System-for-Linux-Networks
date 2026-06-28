from datetime import datetime, timezone

from app.ai.prompt_template import build_prompt
from tests.factories import make_agent, make_event

BASE_TIME = datetime(2026, 6, 20, 10, 0, 0, tzinfo=timezone.utc)


def test_build_prompt_includes_event_details_and_verdict(app):
    agent = make_agent(agent_id="agent-prompt")
    event = make_event(agent, "auth", "Failed password for root from 10.0.0.5", BASE_TIME, "1")

    verdict = {
        "summary": "[ssh_bruteforce] 5 failed attempts",
        "matched_rules": ["ssh_bruteforce"],
    }

    prompt = build_prompt([event], verdict)

    assert "agent-prompt" in prompt
    assert "Failed password for root" in prompt
    assert "ssh_bruteforce" in prompt
    assert "JSON" in prompt


def test_build_prompt_includes_every_event_in_the_batch(app):
    agent = make_agent(agent_id="agent-batch")
    first = make_event(agent, "auth", "first message", BASE_TIME, "1")
    second = make_event(agent, "auth", "second message", BASE_TIME, "2")

    verdict = {"summary": "x", "matched_rules": ["ssh_bruteforce"]}
    prompt = build_prompt([first, second], verdict)

    assert "first message" in prompt
    assert "second message" in prompt
