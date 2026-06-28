# EDR Endpoint Agent

Lightweight Linux agent that watches one or more log files in real time
and forwards new lines to the Central Manager over TCP, per
`docs/protocol.md`. Written in C with no external dependencies (uses
inotify, BSD sockets, and getaddrinfo - all in glibc).

## Build

```bash
cd agent
make
```

Produces `build/edr-agent`.

## Configure

```bash
cp config/agent.conf.example config/agent.conf
```

Edit `config/agent.conf`:
- `agent_id` - must be unique per host.
- `manager_host` / `manager_port` - where the manager's TCP receiver
  listens (default port 9000; see `manager/.env`'s `TCP_PORT`).
- `log_sources` - comma-separated file paths to watch. Each must match
  an entry in the manager's `ALLOWED_LOG_SOURCES`.
- `reconnect_initial_delay_seconds` / `reconnect_max_delay_seconds` -
  capped exponential backoff for reconnecting to the manager.

## Run

```bash
./build/edr-agent config/agent.conf
```

The agent seeks to the end of each configured file on startup - it
never replays existing log history, only lines appended afterward. It
reconnects automatically (with backoff) if the manager is unreachable
or the connection drops. Lines that can't be sent while disconnected
are dropped, not queued: this agent provides best-effort forwarding,
not guaranteed delivery, which matches the manager's reconnect-logic
requirement without the complexity of a durable on-disk queue.

It also detects log rotation (both logrotate's create+rename and
copytruncate strategies) by comparing the watched path's inode and
size against what it has open, reopening from the start when either
changes.

## Real-time file-integrity monitoring (`critical_files`)

Beyond tailing append-only logs, the agent can also watch specific
files directly for modification/attribute-change events via inotify -
useful for files like `/etc/passwd` that don't get new lines appended,
just occasionally edited in place. Configure with:

```
critical_files=/etc/passwd,/etc/hosts,/etc/crontab,/etc/ssh/sshd_config
```

When a watched file changes, the agent synthesizes and forwards a
message itself ("`<path> has been modified ...`"), tagged with the
fixed `log_source: "file_integrity"` - no separate log file, script, or
manual step required. Debounced to one report per file per 2 seconds,
since a single edit (open+write+close) can fire several raw inotify
events.

This is optional - leave `critical_files` unset and the agent works
exactly as before.

**On `~/.bash_history` specifically: a shared-file caveat, not a bug.**
The log-watcher detects rotation/truncation by size shrink, and on a
shrink it looks for the last line it had already forwarded somewhere
in the new content to resume right after it - rather than blindly
replaying everything, which would otherwise re-forward up to
`HISTFILESIZE` already-seen lines every time *any* shell using that
history file exits (confirmed live: bash rewrites the whole file,
trimmed to `HISTFILESIZE` lines, on every shell exit, not just on
unusual rotation). This works correctly and is unit-tested
(`agent/tests/test_log_watcher.c`) for the common case: one shell
writing to the file at a time. With **several concurrent shells**
sharing the same `HISTFILE` (e.g. multiple terminal tabs/IDE panes),
each shell's own in-memory history is independent, and one shell's
exit-time rewrite can occasionally clobber lines another shell wrote
moments earlier - at which point the agent's last-seen anchor line
genuinely isn't present in the new content anymore, so it correctly
falls back to a full replay, occasionally re-forwarding a burst of
already-seen lines. This is a property of bash's own shared-history
design (well known outside this project), not something the agent can
fully resolve by watching the file alone. For a clean, deterministic
demo, close other terminals/IDE panes before running through the test
guide, so only one shell is writing to `~/.bash_history` at a time.

**Privilege note:** watching a file via inotify requires the same read
access as opening it. A normal, unprivileged user can watch
`/etc/passwd`, `/etc/hosts`, `/etc/crontab`, and `/etc/ssh/sshd_config`,
but gets `EACCES` on `/etc/shadow` or `/etc/sudoers` (mode `640`/`440`,
root-only-readable by design). This agent runs least-privilege
deliberately - the same reason it needs `adm` group membership, not
root, for `/var/log/auth.log` - so `/etc/shadow`/`/etc/sudoers` are
left out of the default `critical_files` list rather than worked
around. A deployment that needs that coverage would run the agent (or
a small additional privileged helper) under a service account granted
exactly that extra access, the same tradeoff every real EDR agent's
visibility is bounded by.

Press Ctrl+C (SIGINT) or send SIGTERM to shut down cleanly.

## Test

```bash
make test
```

Runs unit tests for the JSON encoder, config loader, and log watcher
(pure file I/O - no network or manager required).

## Try it end-to-end against the real manager

1. Start the manager (see root `README.md`).
2. Pick a test file path that's in the manager's `ALLOWED_LOG_SOURCES`,
   e.g. add `shell_history` already allowed by default, or use
   `/var/log/auth.log` directly: `sudo touch /var/log/auth.log` then
   run the agent with elevated permissions, or for a no-sudo demo use
   a path you can write to and add it to `ALLOWED_LOG_SOURCES` in
   `manager/.env` (comma-separated), e.g. `/tmp/demo-auth.log`.
3. `touch /tmp/demo-auth.log` and set `log_sources=/tmp/demo-auth.log`
   in `config/agent.conf`.
4. Run the agent: `./build/edr-agent config/agent.conf`.
5. In another terminal: `echo "Failed password for root from 10.0.0.5" >> /tmp/demo-auth.log`
6. Watch the agent print a connection log line, and check the manager's
   dashboard (`http://localhost:5000/dashboard`) or
   `curl http://localhost:5000/api/events` for the new event.

## What's deliberately out of scope

- No durable queue for events sent while disconnected (best-effort
  forwarding only - see above).
- No TLS on the TCP connection (matches the manager's plaintext TCP
  receiver; out of scope for this project per `docs/design.md`).
- Timestamps are the agent's local time when it reads the line, not a
  timestamp parsed out of the log line itself - parsing every distro's
  syslog timestamp format reliably is a much bigger problem than this
  project needs to solve.
- No `process_name`/`pid`/`severity_hint` extraction from raw log text
  - those optional protocol fields are left unset; the manager's rule
  engine and AI analysis work from the raw message text instead.
