# Milestone 9: Integration and Testing — Results

## Scope

Milestone 9's deliverables are end-to-end tests, simulated attack
scenarios, and results documentation, with acceptance criterion "full
system works in a lab demo." This document covers the automated
integration test that exercises the **real, compiled C agent** against
the **real running manager** (not mocks, not the Python `simulate_agent.py`
protocol-level simulator used in earlier milestones) - the only way to
validate the full chain: log monitoring -> TCP forwarding -> ingestion
-> rule engine -> alerting -> dashboard APIs, plus the agent's reconnect
logic against a real manager outage.

The test harness is `tests/integration/run_integration_tests.py`. It:
1. Builds `agent/build/edr-agent` from source.
2. Starts the manager as a real subprocess against an isolated, freshly
   migrated SQLite database and dedicated ports (5099/9099), so it never
   touches the development database or the long-running demo manager.
3. Starts the real agent binary watching real temporary log files.
4. Appends real raw log lines for each scenario and polls the manager's
   dashboard APIs to confirm the expected outcome.
5. Stops the manager mid-stream and restarts it to exercise the agent's
   reconnect logic, then tears everything down.

`GEMINI_API_KEY` is deliberately left empty for this run, so results are
deterministic (rule-based classification only) rather than depending on
a live, rate-limited third-party API call. Live AI analysis was already
verified end-to-end in Milestone 5 (see `defense-notes.md`).

Run it yourself: `python3 tests/integration/run_integration_tests.py`

## Results

| # | Scenario | Result |
|---|----------|--------|
| 1 | Manager starts and reports healthy | PASS |
| 2 | Real compiled agent starts and connects | PASS |
| 3 | 5 failed SSH attempts (real agent, real file) escalate to `high` | PASS |
| 4 | Successful login after failures escalates to `critical` | PASS |
| 5 | 3 failed sudo attempts escalate to `high` | PASS |
| 6 | `curl \| bash` shell command flagged `critical` | PASS |
| 7 | `/etc/shadow` modification flagged `critical` | PASS |
| 8 | Critical event produces a stored `Alert` row | PASS |
| 9 | Benign log line stays at `threat_level: none` | PASS |
| 10 | Quotes/backslashes survive the real agent -> manager TCP/JSON wire round-trip | PASS |
| 11 | Manager comes back up after a simulated outage | PASS |
| 12 | Agent reconnects automatically and resumes forwarding after the outage, with no manual restart | PASS |

**12/12 scenarios passed.**

## Issues found during integration testing

Two real issues surfaced specifically *because* this test wired the
real compiled agent into the real manager, rather than the structured
JSON simulator - exactly what integration testing is for.

### 1. A real product bug: `/api/events` and `/api/analysis` had no tie-breaker for same-second timestamps

The real agent's timestamp (`iso8601_now()` in `agent/src/main.c`) has
only second resolution. A burst of 5 brute-force attempts - a very
realistic attack pattern - lands within the same wall-clock second, so
several `events` rows can share an identical `created_at`. The
dashboard APIs ordered by `created_at DESC` alone, with no secondary
key; SQLite's tie-break for that case falls back to rowid order, which
put an *older* event ahead of the one just inserted. The first
integration test run caught this directly: polling for "the latest SSH
event" returned an event with `threat_level: none` instead of the
`high` one that had actually just landed.

This wasn't just a test artifact - the live web dashboard's "Recent
Events" / "Threat Feed" panels would show the same non-deterministic
ordering whenever multiple events arrive within the same second,
which is common for exactly the burst attacks this system targets.

**Fix:** added `Event.id.desc()` / `AnalysisResult.id.desc()` /
`Agent.id.desc()` as secondary sort keys in `app/api/events.py`,
`app/api/analysis.py`, and `app/api/agents.py` (id is monotonically
increasing with insertion order, so it's a correct, free tie-breaker).
`app/api/alerts.py` already ordered by `Alert.id.desc()` and needed no
change. Covered by new regression tests
(`test_list_events_breaks_created_at_ties_by_id`,
`test_list_analysis_breaks_analyzed_at_ties_by_id`).

### 2. A test-harness timing race in the reconnect scenario (no product bug)

The first version of the reconnect test appended its "manager is back"
line as soon as the *manager* reported healthy - but the *agent*
retries on its own independent backoff timer (1s, 2s, 4s, capped at
8s), not reactively the instant the manager returns. A line appended
in the gap before the agent's next scheduled retry is correctly (by
design) dropped, not queued, since this agent provides best-effort
delivery, not guaranteed delivery (see `agent/README.md`). The test's
`agent.log` showed the exact sequence: `"will retry connecting in
2s"`, then the drop, then `"connected to ..."`.

**Fix:** the test now keeps offering a fresh line every ~1.5s until
one is observed, instead of assuming the very first one will land -
correctly exercising best-effort semantics rather than the test
unfairly demanding stronger delivery guarantees than the agent
promises.

## What this milestone did not (need to) re-test

The rule engine's classification logic itself (Milestone 4), the AI
fallback behavior and live Gemini integration (Milestone 5), live SMTP
delivery (Milestone 6), and the dashboard UI rendering (Milestone 7)
were already verified end-to-end with real external services in their
own milestones - see `defense-notes.md` for those walkthroughs. This
milestone's job was specifically to prove the *real agent binary*
talking to the *real manager* over a *real socket* under realistic
conditions (bursts, outages), which no prior milestone could exercise
since the agent didn't exist yet.
