# AI-Enhanced Endpoint Detection and Response (EDR) / SIEM System for Linux Networks

Final-year project: a lightweight, AI-assisted security monitoring
platform for Linux endpoints. See `project_planning/` for the full
architecture, design, database, protocol, and milestone documents
this build follows, and `docs/` for the same documents copied
alongside the code.

## Current status
**Milestone 1: Central Manager Foundation** — complete.
**Milestone 2: Database Layer** — complete.
**Milestone 3: TCP Receiver** — complete.
**Milestone 4: Rule Engine** — complete.
**Milestone 5: AI Analysis Service** — complete.
**Milestone 6: Alerting System** — complete.
**Milestone 7: Dashboard APIs** — complete (plus a bonus web dashboard UI at `/dashboard`).
**Milestone 8: Endpoint Agent** — complete.
**Milestone 9: Integration and Testing** — complete. All 9 planned milestones are now done.

The Flask application skeleton (app factory, configuration, structured
logging, health check endpoint) is in place, with SQLAlchemy models
and Alembic migrations for `agents`, `events`, `analysis_results`, and
`alerts` (see `docs/database.md`). The manager runs a line-delimited
JSON TCP receiver (`app/workers/tcp_server.py`) on port 9000 alongside
the HTTP app: it validates and normalizes incoming agent payloads per
`docs/protocol.md`, upserts the sending `Agent`, stores each `Event`,
and runs every event through the rule engine (`app/rules/`) — SSH
brute-force, sudo failure, suspicious command, and critical file
modification rules. For events the rule engine flags as suspicious,
the manager sends a batch of related events to the Gemini API
(`app/ai/`) for a structured threat analysis (threat level, confidence
score, summary, recommended action), falling back safely to the
rule-based result if the API key is missing, the call fails, or the
response doesn't validate. Every event gets exactly one
`AnalysisResult` row, benign or suspicious, AI-backed or rule-based.
When a result crosses the alert threshold (`high`/`critical` by
default), the manager emails every configured recipient
(`app/alerts/`, `app/services/alert_service.py`) and records delivery
status as an `Alert` row — verified live end-to-end through real
Gmail SMTP. Four read-only dashboard APIs (`app/api/summary.py`,
`events.py`, `analysis.py`, `alerts.py`) expose this data as JSON:
agent/event/threat/alert counts, filterable event/analysis/alert
lists with pagination, and a single-event detail view with its
analysis embedded. A vanilla HTML/CSS/JS dashboard at `/dashboard`
visualizes all of this (no frontend framework or CDN dependency).

The endpoint agent (`agent/`) is a dependency-free C program: it
watches one or more log files via `inotify`, forwards new lines to the
manager's TCP receiver as line-delimited JSON per `docs/protocol.md`,
and reconnects automatically with capped exponential backoff if the
manager is unreachable. It only forwards lines appended after it
starts (no history replay) and detects log rotation (both
logrotate's create+rename and copytruncate strategies). See
`agent/README.md` for build/run instructions — verified end-to-end
against the real manager, including a real outage-and-recovery test.

`tests/integration/run_integration_tests.py` is the Milestone 9
end-to-end test: it builds the real agent, starts the real manager on
an isolated database and ports, and runs 12 scenarios (SSH brute-force
escalation, sudo failure escalation, suspicious command, critical file
modification + alert, a benign baseline, a special-character wire
round-trip, and a real manager outage/recovery) entirely through the
compiled agent talking to the real manager over a real socket — no
mocks. See `docs/results.md` for the full results writeup, including
two real issues this test caught (a same-second event-ordering bug in
the dashboard APIs, since fixed, and a timing nuance in the test's own
reconnect scenario).

## Repository layout
```text
agent/          C endpoint agent (inotify + TCP client + reconnect)
manager/        Python central manager (Flask + SQLAlchemy)
tests/          Cross-component integration tests (agent + manager together)
docs/           Project documentation (copied from project_planning/)
project_planning/  Original planning documents
```

## Running the manager
```bash
cd manager
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env   # adjust values as needed
python run.py
```

The server starts on `http://localhost:5000` by default. Verify it is
healthy and connected to its database:
```bash
curl http://localhost:5000/health
```

Expected response:
```json
{
  "status": "ok",
  "service": "central-manager",
  "database": "ok",
  "timestamp": "2026-06-20T10:00:00+00:00"
}
```

## Running tests
```bash
cd manager
pytest -q
```
For manually exercising the running system end-to-end (without the
endpoint agent, which doesn't exist yet) see `docs/tests.md` and
`manager/scripts/simulate_agent.py` — a CLI that sends the same
TCP/JSON payloads a real agent would.

## Database migrations
Tables are managed with Flask-Migrate (Alembic). After changing a
model in `app/models/`:
```bash
cd manager
export FLASK_APP=run.py
flask db migrate -m "describe the change"
flask db upgrade
```
On a fresh checkout, just run `flask db upgrade` to create the schema
in `instance/manager.db`.

## Sending a test event to the TCP receiver
With the manager running (`python run.py`), the receiver listens on
`TCP_PORT` (default 9000). Each line must be one JSON object matching
`docs/protocol.md`, newline-terminated:
```bash
python3 - <<'EOF'
import json, socket
payload = {
    "agent_id": "agent001",
    "hostname": "ubuntu-server",
    "log_source": "/var/log/auth.log",
    "timestamp": "2026-06-20T10:00:00Z",
    "message": "Failed password for root from 10.0.0.5",
}
with socket.create_connection(("127.0.0.1", 9000), timeout=3) as sock:
    sock.sendall((json.dumps(payload) + "\n").encode())
    print(sock.recv(4096).decode())
EOF
```
A valid event returns `{"status": "ok", "event_id": "..."}`; a
malformed one returns `{"status": "error", "reason": "..."}`. Every
stored event also gets an `analysis_results` row from the rule engine
— send 5 failed SSH logins from the same `agent_id` within 5 minutes
to see one escalate to `threat_level: "high"`, and for that one the
manager will also call Gemini (if `GEMINI_API_KEY` is set) for a
richer analysis.

## Configuring AI analysis (Gemini)
Set in `.env`:
```bash
GEMINI_API_KEY=your-key-here
GEMINI_MODEL=gemini-2.5-flash   # default; override if needed
```
Leave `GEMINI_API_KEY` empty to run on rule-based classification only
— suspicious events still get a threat level and summary, just without
an AI-generated confidence score or recommended action.

## Configuring alerts
Set in `.env`:
```bash
ALERT_MODE=console            # or "smtp" to send real email
ALERT_MIN_THREAT_LEVEL=high   # low | medium | high | critical
ALERT_RECIPIENTS=alice@example.com,bob@example.com

SMTP_HOST=smtp.gmail.com
SMTP_PORT=587
SMTP_USERNAME=you@gmail.com
SMTP_PASSWORD=your-16-char-app-password   # not your normal Gmail password
```
`ALERT_MODE=console` (default) needs no credentials — it logs the
email instead of sending it, useful for development and demos.
`ALERT_MODE=smtp` sends a real email; with Gmail you need an
[App Password](https://myaccount.google.com/apppasswords) (requires
2-Step Verification), not your account password.

## Dashboard APIs
All read-only, all under `/api`:
```bash
curl http://localhost:5000/api/summary
curl "http://localhost:5000/api/events?agent_id=agent001&limit=20"
curl "http://localhost:5000/api/events?threat_level=critical"
curl http://localhost:5000/api/events/<event_id>      # single event + its analysis
curl "http://localhost:5000/api/analysis?threat_detected=true"
curl "http://localhost:5000/api/alerts?status=failed"
```
`events`, `analysis`, and `alerts` all support `?limit=&offset=`
(default 50, max 200) and return `{"total", "limit", "offset", ...}`.

## Running the integration test
With nothing else required to be running (the script starts and stops
its own manager/agent instances on isolated ports 5099/9099):
```bash
python3 tests/integration/run_integration_tests.py
```
Exits 0 and prints `12/12 scenarios passed.` on success.

## All milestones complete
See `docs/milestones.md` for the full plan and `docs/results.md` for
the Milestone 9 integration test results.
