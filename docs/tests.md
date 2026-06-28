# Manual Test Plan: Central Manager (Milestones 1-7)

A walkthrough test plan for exercising every implemented manager feature
without the endpoint agent (Milestone 8, not yet built). All "agent"
traffic is simulated with `manager/scripts/simulate_agent.py`, a small
CLI that speaks the same TCP/JSON protocol (`docs/protocol.md`) a real
agent would.

This complements, not replaces, the automated suite (`pytest -q`,
88 tests as of Milestone 7). That suite checks code-level correctness
on every change; this document checks the *running system* end-to-end,
the way a human would for a demo or a defense.

## Prerequisites

```bash
cd manager
python3 -m venv .venv && source .venv/bin/activate   # if not already set up
pip install -r requirements.txt
cp .env.example .env   # if you don't already have one
```

Edit `.env`:
- `ALERT_RECIPIENTS=you@example.com` — required to see TC-12/TC-13/TC-20 produce alerts.
- Leave `ALERT_MODE=console` unless you specifically want to test real
  SMTP delivery (TC-14) — that needs real credentials and sends a real
  email.
- `GEMINI_API_KEY` is optional. Leave blank to test the rule-only
  fallback path (TC-11); set it to see real AI-refined analysis
  (TC-10).

Apply migrations and start the manager:
```bash
export FLASK_APP=run.py
flask db upgrade
python run.py
```
This starts the HTTP API on port 5000 and the TCP receiver on port
9000. Leave it running in one terminal; run the commands below in
another, from the `manager/` directory.

**Tip:** for a clean slate between test sections, stop the manager,
delete `instance/manager.db` and `logs/manager.log`, then
`flask db upgrade` and restart. Most test cases below don't require
this — agent IDs are unique per scenario specifically so they don't
interfere with each other.

## Using the simulator script

```bash
# One event, fields on the command line
python scripts/simulate_agent.py --agent-id agent001 --hostname web-01 \
  --log-source /var/log/auth.log \
  --message "Accepted password for alice from 10.0.0.20"

# Repeat the same message N times, 1 second apart (for threshold rules)
python scripts/simulate_agent.py --agent-id agent002 --hostname db-01 \
  --log-source /var/log/auth.log \
  --message "Failed password for root from 198.51.100.20" --repeat 5

# A prebuilt multi-event scenario
python scripts/simulate_agent.py --file scripts/scenarios/ssh_bruteforce.json

# Raw/malformed text, to test rejection handling
python scripts/simulate_agent.py --raw "this is not json"
```
Prebuilt scenarios live in `scripts/scenarios/`: `ssh_bruteforce.json`,
`sudo_failure.json`, `suspicious_command.json`,
`critical_file_modification.json`, `benign.json`,
`malformed_missing_field.json`. Each prints the request and the
manager's response for every line sent.

---

## 1. Manager startup and health

### TC-01: Health check reports DB connectivity
**Steps**
```bash
curl http://localhost:5000/health
```
**Expected:** HTTP 200, `{"status": "ok", "database": "ok", ...}`.

- [ ] Pass

---

## 2. TCP ingestion (Milestone 3)

### TC-02: Valid event is accepted and stored
**Steps**
```bash
python scripts/simulate_agent.py --agent-id tc02-agent --hostname web-01 \
  --log-source /var/log/auth.log \
  --message "Accepted password for alice from 10.0.0.20"
```
**Expected:** `{"status": "ok", "event_id": "<uuid>"}`. Then:
```bash
curl http://localhost:5000/api/events/<event_id>
```
returns the stored event with `raw_message` matching what was sent.

- [ ] Pass

### TC-03: Missing required field is rejected
**Steps**
```bash
python scripts/simulate_agent.py --file scripts/scenarios/malformed_missing_field.json
```
**Expected:** `{"status": "error", "reason": "missing required field: log_source"}`.
No agent or event row is created for `test-malformed-agent` (check via
`flask shell` or `/api/events?agent_id=test-malformed-agent` → `total: 0`).

- [ ] Pass

### TC-04: Non-JSON input is rejected without crashing the connection
**Steps**
```bash
python scripts/simulate_agent.py --raw "this is not json"
```
**Expected:** `{"status": "error", "reason": "invalid JSON"}`. The
manager process keeps running (check `curl http://localhost:5000/health`
still returns 200 afterward).

- [ ] Pass

### TC-22: Repeat events from the same agent_id reuse one Agent row
**Steps**
```bash
python scripts/simulate_agent.py --agent-id tc22-agent --hostname web-01 \
  --log-source /var/log/auth.log --message "event one"
python scripts/simulate_agent.py --agent-id tc22-agent --hostname web-01 \
  --log-source /var/log/auth.log --message "event two"
curl "http://localhost:5000/api/events?agent_id=tc22-agent"
```
**Expected:** `total: 2` events, both under the same `agent.agent_id`.
Confirm via `flask shell` that only one `Agent` row exists for
`tc22-agent` (`Agent.query.filter_by(agent_id="tc22-agent").count()`
should be `1`).

- [ ] Pass

---

## 3. Rule engine (Milestone 4)

### TC-05: SSH brute-force escalates after threshold, then success-after-failure is critical
**Steps**
```bash
python scripts/simulate_agent.py --file scripts/scenarios/ssh_bruteforce.json
curl "http://localhost:5000/api/events?agent_id=test-ssh-agent"
```
**Expected:** first 4 failed-login events have `threat_level: "none"`
in their analysis; the 5th escalates to `"high"` (or higher if AI is
configured); the 6th (`Accepted password...`) comes back `"critical"`
(successful login after repeated failures).

- [ ] Pass

### TC-06: Sudo failures escalate after threshold
**Steps**
```bash
python scripts/simulate_agent.py --file scripts/scenarios/sudo_failure.json
curl "http://localhost:5000/api/events?agent_id=test-sudo-agent"
```
**Expected:** 1st event `"medium"`, 3rd event `"high"` (3 failures
within the window).

- [ ] Pass

### TC-07: Suspicious shell commands are flagged by severity
**Steps**
```bash
python scripts/simulate_agent.py --file scripts/scenarios/suspicious_command.json
curl "http://localhost:5000/api/events?agent_id=test-cmd-agent"
```
**Expected:** `curl | bash` → `"critical"`, `useradd` → `"high"`,
`chmod +x` → `"medium"`.

- [ ] Pass

### TC-08: Critical file modification is always critical
**Steps**
```bash
python scripts/simulate_agent.py --file scripts/scenarios/critical_file_modification.json
curl "http://localhost:5000/api/events?agent_id=test-file-agent"
```
**Expected:** all three events (`/etc/passwd`, `/etc/shadow`,
`/etc/sudoers`) come back `threat_level: "critical"`.

- [ ] Pass

### TC-09: Benign events are classified none, not flagged
**Steps**
```bash
python scripts/simulate_agent.py --file scripts/scenarios/benign.json
curl "http://localhost:5000/api/events?agent_id=test-benign-agent"
```
**Expected:** both events `threat_level: "none"`, `threat_detected: false`.

- [ ] Pass

---

## 4. AI analysis (Milestone 5)

### TC-10: Suspicious event gets a real AI-generated analysis
**Precondition:** `GEMINI_API_KEY` set to a working key in `.env`
(restart the manager after editing).
**Steps**
```bash
python scripts/simulate_agent.py --agent-id tc10-agent --hostname db-01 \
  --log-source file_integrity --message "Modified file: /etc/shadow"
curl "http://localhost:5000/api/events?agent_id=tc10-agent&threat_level=critical"
```
**Expected:** the event's `analysis.confidence_score` is a real number
(not null) and `analysis.recommended_action`/`analysis_summary` read
like genuine, specific security advice (not the generic rule-engine
sentence "Modification detected on critical file: ...").

- [ ] Pass

### TC-11: Invalid/missing API key falls back to rule-based classification safely
**Precondition:** set `GEMINI_API_KEY=invalid-key-for-testing` (or
leave it blank) and restart the manager.
**Steps**
```bash
python scripts/simulate_agent.py --agent-id tc11-agent --hostname db-01 \
  --log-source file_integrity --message "Modified file: /etc/shadow"
curl "http://localhost:5000/api/events?agent_id=tc11-agent"
```
Check `logs/manager.log` for a line like
`Gemini call failed, falling back to rule-based classification: ...`
(or `GEMINI_API_KEY not configured; using rule-based classification`
if left blank).
**Expected:** the manager does not crash or hang; the event still gets
`threat_level: "critical"` with `confidence_score: null` and the
generic rule-engine summary text.

- [ ] Pass

---

## 5. Alerting (Milestone 6)

### TC-12: High/critical events trigger an alert (console mode)
**Precondition:** `ALERT_MODE=console`, `ALERT_RECIPIENTS` set, manager restarted.
**Steps**
```bash
python scripts/simulate_agent.py --agent-id tc12-agent --hostname db-01 \
  --log-source file_integrity --message "Modified file: /etc/passwd"
```
Check `logs/manager.log` for a line starting with
`[console-mode email] to=... subject=[EDR Alert] CRITICAL...`
followed by the full email body.
**Expected:**
```bash
curl "http://localhost:5000/api/alerts?status=sent"
```
includes an alert for this event's analysis, with a non-null `sent_at`.

- [ ] Pass

### TC-13: Benign/low/medium events do not trigger an alert
**Steps**
```bash
python scripts/simulate_agent.py --agent-id tc13-agent --hostname web-01 \
  --log-source /var/log/auth.log --message "Accepted password for alice from 10.0.0.20"
curl "http://localhost:5000/api/alerts"
```
**Expected:** no new alert row referencing this event's analysis (check
total count before/after, or filter by recipient/time).

- [ ] Pass

### TC-14: Real SMTP delivery (optional, needs real credentials)
**Precondition:** `ALERT_MODE=smtp`, real `SMTP_HOST`/`SMTP_USERNAME`/
`SMTP_PASSWORD` (e.g. Gmail with an App Password), manager restarted.
**Warning:** this sends a real email.
**Steps**
```bash
python scripts/simulate_agent.py --agent-id tc14-agent --hostname db-01 \
  --log-source file_integrity --message "Modified file: /etc/sudoers"
```
**Expected:** the configured recipient receives a real email with
subject `[EDR Alert] CRITICAL threat detected on db-01`.
`curl http://localhost:5000/api/alerts` shows `status: "sent"` with a
real `sent_at` timestamp for this event.

- [ ] Pass

### TC-15: Alert threshold is configurable
**Precondition:** set `ALERT_MIN_THREAT_LEVEL=medium` and restart.
**Steps**
```bash
python scripts/simulate_agent.py --file scripts/scenarios/sudo_failure.json
curl "http://localhost:5000/api/alerts"
```
**Expected:** the first sudo-failure event (`threat_level: "medium"`)
now also produces an alert, where it would not have under the default
`high` threshold (compare against TC-06's result with the default
threshold).

- [ ] Pass

---

## 6. Dashboard APIs (Milestone 7)

### TC-16: Summary reflects real counts
**Steps**
```bash
curl http://localhost:5000/api/summary
```
**Expected:** `agents.total`/`online`, `events.total`, `threat_levels`,
and `alerts.total/sent/failed` all match what you've sent so far in
this session (sanity-check against the scenarios you've run).

- [ ] Pass

### TC-17: Events list supports filtering
**Steps**
```bash
curl "http://localhost:5000/api/events?agent_id=test-ssh-agent"
curl "http://localhost:5000/api/events?event_type=shell_command"
curl "http://localhost:5000/api/events?threat_level=critical"
```
**Expected:** each call returns only matching events; `total` reflects
the filtered count, not the whole table.

- [ ] Pass

### TC-18: Pagination params are respected and clamped
**Steps**
```bash
curl "http://localhost:5000/api/events?limit=2&offset=1"
curl "http://localhost:5000/api/events?limit=99999"
```
**Expected:** first call returns exactly 2 events starting from the
2nd-newest; second call's response has `"limit": 200` (clamped), not
99999.

- [ ] Pass

### TC-19: Analysis list supports filtering
**Steps**
```bash
curl "http://localhost:5000/api/analysis?threat_level=critical"
curl "http://localhost:5000/api/analysis?threat_detected=false"
```
**Expected:** results match the filter in each case.

- [ ] Pass

### TC-20: Alerts list supports filtering
**Steps**
```bash
curl "http://localhost:5000/api/alerts?status=sent"
curl "http://localhost:5000/api/alerts?alert_type=email"
```
**Expected:** results match the filter; alerts are ordered newest first.

- [ ] Pass

### TC-21: Event detail and 404
**Steps**
```bash
curl http://localhost:5000/api/events/<a-real-event_id>
curl -i http://localhost:5000/api/events/does-not-exist
```
**Expected:** first call returns the event with an embedded
`"analysis"` object; second call returns HTTP 404 with
`{"status": "error", "reason": "event not found"}`.

- [ ] Pass

---

## 7. Persistence

### TC-23: Data survives a manager restart
**Steps**
```bash
# note the current total
curl http://localhost:5000/api/summary
# stop the manager (Ctrl+C), then:
python run.py
curl http://localhost:5000/api/summary
```
**Expected:** counts are identical before and after restart (data
lives in `instance/manager.db`, not in memory).

- [ ] Pass

---

## Result log

| Date | Tester | Sections passed | Notes |
|------|--------|------------------|-------|
|      |        |                  |       |
