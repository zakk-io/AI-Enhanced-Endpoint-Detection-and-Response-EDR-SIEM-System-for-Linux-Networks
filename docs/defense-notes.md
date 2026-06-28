# Defense Notes

Quick reference for explaining design decisions during a project defense.

## Why this architecture?
The central manager was built first because it defines the message
format, schema, validation rules, and analysis workflow that the
endpoint agent must conform to. Building the agent first would have
risked rework.

## Why Flask + SQLAlchemy + SQLite?
- Flask: minimal, well-understood, easy to extend with blueprints per
  milestone (events, analysis, alerts, dashboard).
- SQLAlchemy: ORM gives a clear, typed schema (see `docs/database.md`)
  without hand-written SQL scattered across the codebase.
- SQLite: zero-setup for development and demoing; the `DATABASE_URL`
  config value allows swapping to Postgres/MySQL later without code
  changes.

## Why an application factory (`create_app`)?
Keeps configuration, extensions, and blueprints decoupled so the same
codebase can run under different configs (development, testing,
production) and so tests can spin up isolated app instances.

## What's deliberately NOT included yet
- No endpoint agent — explicitly excluded per the build prompt
  (Milestone 8).
- No agent "offline" detection (no heartbeat timeout sweep yet) —
  `Agent.status` is only ever set to "online" on ingestion.
- No write/auth on the dashboard APIs — they're read-only GET
  endpoints with no authentication, matching "expose data for
  frontend display" from the milestone objective. A real deployment
  would need an auth layer in front of `/api/*` before exposing it
  beyond localhost.

## Why are the dashboard APIs unauthenticated?
The milestone's deliverable is "expose data for frontend display,"
and the build prompt scopes each milestone narrowly. Authentication
wasn't called out in the milestone plan, so adding it now would be
guessing at a design the project hasn't specified (which auth scheme,
single dashboard user vs. multi-tenant, etc.). Flagged here as a gap
to close before any deployment beyond a local demo.

## Why a console alert mode instead of always requiring real SMTP?
`docs/design.md` lists "Risk: noisy alerts" and the project needs to
demo without depending on a stranger's SMTP credentials being
present. `ALERT_MODE=console` (default) logs the would-be email
instead of sending it — same code path, same `Alert` row with
`status: "sent"`, just no network call. `ALERT_MODE=smtp` sends a
real email. This is what the milestone's acceptance criterion ("alert
email is delivered in test mode and real mode") asks for directly.

## Why an alert threshold (ALERT_MIN_THREAT_LEVEL) instead of alerting on every threat_detected=True?
Without a floor, a single `medium`-level failed-sudo attempt would
email someone — exactly the "noisy alerts" risk the design doc warns
about. Defaulting the threshold to `high` means only `high`/`critical`
results trigger email; `low`/`medium` are still visible in
`analysis_results` for later review, just not paged on.

## Why does every event get an AnalysisResult, not just suspicious ones?
The sequence diagram in `docs/diagrams.md` shows two paths after rule
evaluation: suspicious events go to AI, benign events go straight to
"store normal classification." The database design doc explicitly
allows for this: `analysis_results` "stores AI or rule-based analysis
output" — the rule engine's verdict *is* a valid analysis result, not
just a gate.

## Why decide AI-vs-rule-based before inserting, instead of inserting then updating?
`app/services/analysis_service.py` computes the rule verdict, calls
Gemini only if the event is suspicious, and builds one
`AnalysisResult` from whichever result is authoritative (AI if
available, rule-based otherwise) — a single insert per event. This
keeps the one-to-one event-to-analysis relationship simple: there's
never a "pending AI" row to find and update later, just one decision
made before the one write.

## Why does the AI step only fire for suspicious events?
`docs/design.md` calls out LLM API cost and noisy alerts as project
risks. The rule engine already filters out the overwhelming majority
of benign traffic for free; only events it flags get the (paid,
slower) Gemini call. `tests/test_analysis_service.py` has a test that
asserts `analyze_batch` is never invoked for a benign event.

## Why funnel every Gemini SDK failure through one GeminiClientError?
The SDK can raise different exception types for network errors, bad
auth, and quota limits. `app/ai/gemini_client.py` catches broad
`Exception` deliberately (the one place in the codebase that does)
and re-raises as `GeminiClientError`, so
`app/ai/gemini_analyzer.py` has exactly one failure path to handle
before falling back to rule-based classification — directly
implementing the "Risk: LLM API failure" mitigation from
`docs/design.md`.

## A real bug this milestone caught: `.env` was never loaded
`python-dotenv` was listed in `requirements.txt` since Milestone 1 but
nothing ever called `load_dotenv()` — every `.env` setting was
silently ignored. It only surfaced now because testing the Gemini key
required `.env` to actually work. Fixed in `config/config.py`
(`load_dotenv(BASE_DIR / ".env")`). Fixing it also exposed a second
latent bug: Flask-SQLAlchemy resolves *relative* SQLite paths against
`app.instance_path`, not the process's cwd, so the original
`.env.example` value `sqlite:///instance/manager.db` resolved to a
nonexistent nested `instance/instance/manager.db`. Corrected to
`sqlite:///manager.db`. `TestingConfig` now also force-overrides
`GEMINI_API_KEY`, `ALERT_MODE`, and `ALERT_RECIPIENTS` so tests never
depend on, or accidentally trigger, a real secret or network call
configured in a developer's `.env`.

## Real SMTP was verified, not just mocked
`tests/test_email_sender.py` mocks `smtplib.SMTP` so the suite runs
offline. The actual SMTP path was also verified against a real Gmail
account using an App Password (`smtp.gmail.com:587`, STARTTLS) — the
exact same flow Nodemailer uses for Gmail in Node.js. A real critical
event produced a real email with AI-generated content, confirmed
received in the recipient's inbox.

## Why `google-genai` instead of `google-generativeai`?
The latter (initially installed) raised a `FutureWarning` on import:
Google ended support for it in favor of the unified `google-genai`
SDK. Switched before shipping rather than building on a deprecated
dependency.

## Why gemini-2.5-flash as the default model?
Live-tested against the real API: `gemini-2.0-flash` returned a
quota error (limit 0 on this key's free tier) and `gemini-1.5-flash`
returned 404 (not available on this API version). `gemini-2.5-flash`
and `gemini-flash-latest` both worked. `GEMINI_MODEL` is configurable
via `.env` if your own key has different quota/availability.

## Why query recent events in Python instead of in SQL?
SQLite has no portable regex support, and the failure-pattern matching
(`"failed password"`, `"authentication failure"`, etc.) needs to run
against `raw_message` text. Pulling the small windowed result set
(a handful of rows per agent per few minutes) and filtering in Python
keeps the rules readable without a SQLite extension dependency. This
is fine at the project's scale; it would need revisiting before any
production-volume deployment.

## Why a threaded socket server instead of asyncio?
`socketserver.ThreadingTCPServer` is stdlib, easy to reason about, and
matches the "modular, not over-engineered" brief. Each connection gets
its own thread and its own Flask app context, so the SQLAlchemy
session usage is identical to a normal request — no separate
async session-handling story to explain in a defense.

## Why is run.py's TCP server guarded by `if __name__ == "__main__"`?
`flask db migrate`/`flask shell` import `app` from `run.py` at module
level without executing it as a script. If the TCP server started at
import time, every `flask` CLI command would also try to bind port
9000. Starting it only in the `__main__` block keeps those commands
side-effect-free.

## Why Flask-Migrate (Alembic) instead of db.create_all()?
`create_all()` is fine for tests (see `tests/conftest.py`) but cannot
express schema changes over time. Alembic migrations under
`manager/migrations/versions/` give a reviewable, version-controlled
history of every schema change — important for a project that will
keep evolving across milestones.

## Why to_dict() methods on the models instead of a separate serializer module?
Milestones 1-6 deliberately held off on adding `to_dict()` — there
was no consumer for it yet, and adding serialization ahead of need is
exactly the kind of premature abstraction this project avoids. Once
the dashboard APIs needed JSON output, the natural, minimal place to
add it was on the models themselves (a common, simple Flask pattern),
not a parallel serializers package.

## Why was /api/agents added after the original four endpoints?
The milestone plan only listed summary, events, analysis, alerts;
agent status counts were folded into `/api/summary`. Once the web
dashboard needed a full per-agent table (hostname, status, last seen),
a listing endpoint became a real, present need rather than a
hypothetical future one — so `app/api/agents.py` was added then, not
preemptively.

## Why clamp invalid pagination params instead of returning 400?
The TCP ingestion protocol (Milestone 3) is strict by design — it's
machine-to-machine and malformed input should be rejected loudly. The
dashboard APIs are different: they're queried by a frontend a human
is looking at, where a bad `?limit=` typo shouldn't break the page.
`app/api/pagination.py` clamps to defaults/bounds instead of erroring.

## Why filter by threat_level via a SQL join instead of fetching and filtering in Python?
Unlike the rule engine's regex-style text matching (which has no
SQLite-native equivalent), `threat_level` is an exact-match column on
`analysis_results`. `Event.query.join(Event.analysis_result).filter(...)`
pushes the filter to the database, which scales to far more rows than
pulling everything into Python first.

## Why hand-roll the JSON encoder instead of vendoring a C JSON library?
The agent only ever needs to *build* one fixed-shape object (the event
payload) and skim the manager's tiny ack for I/O success/failure — it
never needs a general parser. Vendoring cJSON (or similar) for that
would add a dependency with no corresponding reduction in complexity;
`agent/src/json_writer.c` is ~70 lines with proper escaping (quotes,
backslashes, control characters) and is directly unit-testable.

## Why does the agent forward from the end of the file, never replaying history?
`docs/architecture.md` describes the agent as "sends only new lines."
On every restart, replaying an entire pre-existing log file (which
could be megabytes from before the agent ever ran) would flood the
manager's rule engine and AI pipeline with stale events on every
agent restart — not a realistic monitoring behavior. The agent
`fstat()`s each file at startup and starts reading from its current
size.

## Why drop lines instead of queuing them during a manager outage?
The milestone's acceptance criterion is "agent forwards new log lines
successfully" and the architecture doc promises reconnect logic, not
guaranteed delivery. A durable on-disk queue (with replay, dedup, and
crash-safety) is a meaningfully larger problem than this project's
scope calls for. The agent drops what it can't send and logs the drop
to stderr — best-effort forwarding, which is consistent with most
lightweight log-forwarding agents (e.g. Filebeat without its
persistent registry/spool enabled).

## Why exponential backoff instead of a fixed retry interval?
A fixed short interval (e.g. retry every 1s) would hammer the manager
with reconnect attempts during an extended outage; a fixed long
interval would delay recovery after a brief blip. Capped exponential
backoff (`reconnect_initial_delay_seconds`, doubling up to
`reconnect_max_delay_seconds`) gets both: fast recovery from short
drops, low overhead during long ones. Verified live by killing the
manager mid-stream and watching the agent retry at 1s, 2s, 4s, 8s
before reconnecting successfully once the manager was back up.

## Why use inotify only as a wakeup signal, not for its event payload?
Matching inotify's `wd` (watch descriptor) field in each event back to
the right source, and reasoning about partial/combined event batches,
adds real complexity for no benefit here: `log_watcher_poll()` instead
drains the inotify fd unconditionally, then re-scans *every* source by
comparing its current size to last-read offset. This is simpler,
can't miss an update due to event-coalescing, and made the rotation
check (see below) free to bolt onto the same scan.

## How does the agent handle log rotation?
Both common logrotate strategies needed handling: "create new file,
rename old" (the path's inode changes) and "copytruncate" (the inode
stays, but size drops below what's already been read). Before each
read, `handle_rotation_if_needed()` `stat()`s the path and compares
inode and size against what's open; a mismatch closes and reopens
from byte 0. Verified with a unit test that truncates a file out from
under an active watcher and confirms the next line read is the new
content, not stale offset garbage.

## Why select() with a 2-second timeout instead of blocking purely on inotify?
Blocking solely on the inotify fd would mean the reconnect-attempt
timer is never checked while disconnected and idle (no log activity to
wake the loop), so the agent could miss its own backoff schedule. The
2-second `select()` timeout guarantees the main loop revisits both the
reconnect clock and every source's rotation check regardless of
whether the watched files changed.

## A real bug this milestone caught: stdout buffering hid log output
`printf`-based status lines (`"agent: connected to ..."`) never
appeared when stdout was redirected to a file during testing — glibc
fully buffers stdout when it isn't a TTY, so the messages sat in a
buffer that was never flushed before the next `sleep`. The same would
happen under systemd's journal in a real deployment. Fixed with
`setvbuf(stdout, NULL, _IOLBF, 0)` at startup so log lines appear
immediately whether run interactively or as a service.

## A real bug this milestone caught: glibc hides POSIX declarations under -std=c11
The first build failed outright: `struct addrinfo`, `gethostname`,
`pread`, and `gmtime_r` were all "undefined" despite `#include`-ing
the right headers. Strict `-std=c11` mode makes glibc hide anything
not in pure ISO C unless a feature-test macro opts back in. Fixed by
adding `-D_DEFAULT_SOURCE` to the Makefile's `CFLAGS`, which restores
the POSIX/BSD declarations these functions need.

## Verified live: the real compiled agent against the real manager
Beyond unit tests, `agent/build/edr-agent` was run as an actual
process against a live manager: appending real lines to a watched
file produced real `Event` rows visible via `/api/events`, with the
agent's actual `gethostname()`/local-IP detection showing up correctly
in the stored data. The manager was then killed mid-stream to confirm
the agent detected the dropped connection, backed off, and resumed
forwarding successfully once the manager came back — the acceptance
criterion exercised end-to-end, not just asserted in a unit test.

## A real bug caught by testing against a real laptop's real auth.log
`docs/full-system-test-guide.md`'s laptop-as-endpoint testing path
runs the real agent against this machine's actual `/var/log/auth.log`
instead of a synthetic `/tmp` file - and that surfaced a real
detection gap no prior test caught. `ssh_bruteforce.py`'s
`SUCCESS_PATTERN` included the generic phrase `"session opened for
user"`, intended to catch SSH login sessions. But that exact phrase is
written by PAM's *generic* session module for any service - cron, su,
sudo, and sshd alike (confirmed directly: this laptop's real
`auth.log` is full of `pam_unix(cron:session): session opened for
user...` lines). Sequence: 3 real failed `sudo` attempts (typed a
wrong password on purpose), then one real *correct* `sudo` command -
the success line's PAM session message satisfied
`_check_success_after_failures`'s "3+ recent failures" threshold and
incorrectly escalated to `"critical"`, "possible compromised
credential" - a false positive for an everyday, unrelated successful
sudo. A throwaway `/tmp` test file never exposed this, since nothing
else writes that phrase into a file you control by hand; only a real
multi-service log file does.

Fixed by narrowing `SUCCESS_PATTERN` to sshd's actual log format -
`"accepted (password|publickey|keyboard-interactive)"` - dropping the
generic PAM phrase entirely. This also fixed a second, smaller
pre-existing gap in the same line: the old pattern only matched
`"accepted password"`, silently missing every key-based SSH login
(`"Accepted publickey for ..."`), which is arguably the more common
real-world case. Regression tests:
`test_unrelated_pam_session_message_does_not_trigger` (the false
positive that was found) and `test_accepted_publickey_after_failures_is_critical`
(the missed-coverage gap), both in
`manager/tests/test_rules_ssh_bruteforce.py`. This is the second
"only a real deployment surfaces this" finding in the project (the
first being Milestone 9's same-second ordering bug below) - both
support the same lesson: synthetic test fixtures you fully control
can't expose bugs that only appear when real, multi-source system
data flows through the same field.

## A real bug this milestone caught: same-second event ordering had no tie-breaker
Milestone 9's integration test wires the *real* compiled agent (whose
timestamp has only second resolution, see `agent/src/main.c`) into the
*real* manager, then sends a realistic burst - 5 brute-force attempts
landing within the same wall-clock second. `/api/events` and
`/api/analysis` ordered by `created_at DESC` alone; SQLite's tie-break
without a secondary key put an *older* tied row ahead of the
just-inserted one. The test caught this directly: polling for "the
latest SSH event" returned `threat_level: none` instead of the `high`
result that had actually just landed. This wasn't just a test
artifact - the live dashboard's event/threat feed panels would show
the same non-deterministic relative order under exactly the burst
conditions this system is built to detect. No earlier milestone's unit
tests could have caught this: they construct events with explicit,
distinct timestamps, side-stepping the coarse real-world resolution a
real agent actually produces. Fixed by adding `Event.id.desc()` /
`AnalysisResult.id.desc()` / `Agent.id.desc()` as secondary sort keys
(see `docs/results.md` for the full writeup and regression tests).

## Why does the integration test disable the Gemini API key?
`tests/integration/run_integration_tests.py` sets `GEMINI_API_KEY=""`
so every run is deterministic - the rule engine's output doesn't
depend on a live, rate-limited third-party call that could be slow,
quota-limited, or transiently unavailable (Milestone 5 already hit a
real 503 from Gemini once). Live AI analysis was verified end-to-end
separately in Milestone 5; this milestone's job is to prove the real
agent talks to the real manager correctly, not to re-verify Gemini.

## How to demonstrate Milestones 1-9
1. `cd manager && python -m venv .venv && source .venv/bin/activate`
2. `pip install -r requirements.txt`
3. `cp .env.example .env` and set `GEMINI_API_KEY` (optional) and
   `ALERT_RECIPIENTS` (required to see alerts fire; leave
   `ALERT_MODE=console` to avoid needing real SMTP credentials).
4. `export FLASK_APP=run.py && flask db upgrade` — creates
   `agents`, `events`, `analysis_results`, `alerts` tables.
5. `python run.py` — starts both the HTTP app (port 5000) and the
   TCP receiver (port 9000).
6. `curl http://localhost:5000/health` — shows app + DB connectivity.
7. Send a TCP event (see root README "Sending a test event to the
   TCP receiver") — show a valid event being stored, then a malformed
   one being rejected with a protocol-shaped error.
8. Send 5 failed-SSH events for the same `agent_id` within a few
   seconds — the first four get `threat_level: "none"`, the fifth
   escalates to `"high"`/AI-refined verdict (`ssh_bruteforce` +
   Gemini, if configured) **and** triggers a console-mode alert email
   visible in `logs/manager.log`. Send a `log_source: "file_integrity"`
   event mentioning `/etc/shadow` to show a `"critical"` verdict and
   another alert.
9. `flask shell` → query `Event`/`AnalysisResult`/`Alert` to show rows
   landed in the real SQLite file, including `confidence_score` and
   `recommended_action` from the real Gemini call, and `Alert.status`.
10. Temporarily set an invalid `GEMINI_API_KEY` and repeat step 8 to
    show the safe fallback to rule-based classification in the logs.
11. Set `ALERT_MODE=smtp` with real SMTP credentials (Gmail App
    Password works — same flow as Nodemailer) and repeat step 8 to
    show a real email delivered, with `Alert.status: "sent"` and a
    real `sent_at` timestamp.
12. `curl http://localhost:5000/api/summary` — agent/event/threat/alert
    counts in one call. `curl "http://localhost:5000/api/events?threat_level=critical"`
    and `curl "http://localhost:5000/api/analysis?threat_detected=true"`
    to show filtering. `curl http://localhost:5000/api/events/<event_id>`
    for a single event with its embedded AI analysis.
13. `pytest -q` — shows all automated tests passing (88 tests),
    including a real socket-level integration test
    (`tests/test_tcp_server.py`), the rule engine suite, the AI
    package tests (mocked Gemini client), the alerting suite (mocked
    smtplib), and the dashboard API suite (Flask test client, no
    sockets needed) — the whole suite runs offline.
14. Point to `app/<module>/__init__.py` docstrings across `validators`,
    `normalizers`, `rules`, `ai`, `alerts`, and `api` to show how each
    milestone built directly on the placeholder scaffolding from
    Milestone 1.
15. `cd agent && make && make test` — builds the C agent and runs its
    unit tests (JSON encoder, config loader, log watcher rotation/
    partial-line handling) with no network or manager needed.
16. With the manager running, add a writable test path to
    `ALLOWED_LOG_SOURCES` in `manager/.env` (e.g. `/tmp/demo.log`),
    point `agent/config/agent.conf`'s `log_sources` at it, and run
    `./build/edr-agent config/agent.conf`. `echo "..." >> /tmp/demo.log`
    and show the resulting `Event` row via
    `curl http://localhost:5000/api/events`.
17. Kill the manager process while the agent is running — show the
    agent logging `"send failed, connection lost"` then retrying with
    doubling backoff (1s, 2s, 4s, 8s...). Restart the manager and show
    the agent reconnecting automatically and successfully forwarding
    the next appended line, with no agent restart needed.
18. `python3 tests/integration/run_integration_tests.py` — the
    Milestone 9 deliverable: builds the real agent, starts the real
    manager on isolated ports/database, and runs all 12 scenarios above
    automatically end-to-end (including the outage/recovery test),
    printing a PASS/FAIL line per scenario and exiting 0 only if all
    pass. See `docs/results.md` for the full results writeup and the
    two real issues this test caught.
