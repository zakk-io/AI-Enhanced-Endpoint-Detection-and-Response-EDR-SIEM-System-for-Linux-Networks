#!/usr/bin/env python3
"""Simulate an endpoint agent: send one or more JSON log events to the
Central Manager's TCP receiver, without needing the real C agent
(Milestone 8). Used for manually exercising the manager - see
docs/tests.md for the full test plan built on top of this script.

Usage:
    # Send a single event
    python scripts/simulate_agent.py --agent-id agent001 --hostname web-01 \\
        --log-source /var/log/auth.log \\
        --message "Failed password for root from 10.0.0.5"

    # Repeat the same event N times, one second apart (e.g. for brute-force)
    python scripts/simulate_agent.py --agent-id agent001 --hostname web-01 \\
        --log-source /var/log/auth.log \\
        --message "Failed password for root from 10.0.0.5" --repeat 5

    # Send a prebuilt multi-event scenario from a JSON file
    python scripts/simulate_agent.py --file scenarios/ssh_bruteforce.json

    # Send raw, possibly-invalid text (to test malformed-input handling)
    python scripts/simulate_agent.py --raw "this is not json"
"""

import argparse
import json
import socket
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path


def build_event(args):
    event = {
        "agent_id": args.agent_id,
        "hostname": args.hostname,
        "log_source": args.log_source,
        "message": args.message,
    }
    if args.ip_address:
        event["ip_address"] = args.ip_address
    if args.process_name:
        event["process_name"] = args.process_name
    if args.pid is not None:
        event["pid"] = args.pid
    if args.severity_hint:
        event["severity_hint"] = args.severity_hint
    return event


def build_events(args):
    if args.file:
        data = json.loads(Path(args.file).read_text())
        return data if isinstance(data, list) else [data]

    if not all([args.agent_id, args.hostname, args.log_source, args.message]):
        raise SystemExit(
            "--agent-id, --hostname, --log-source, and --message are required unless --file is given"
        )

    base_time = datetime.now(timezone.utc)
    events = []
    for i in range(args.repeat):
        event = build_event(args)
        timestamp = args.timestamp or (base_time + timedelta(seconds=i))
        if isinstance(timestamp, datetime):
            timestamp = timestamp.strftime("%Y-%m-%dT%H:%M:%SZ")
        event["timestamp"] = timestamp
        events.append(event)
    return events


def send_lines(host, port, lines, delay):
    with socket.create_connection((host, port), timeout=10) as sock:
        sock.settimeout(10)
        for line in lines:
            sock.sendall((line + "\n").encode("utf-8"))
            response = sock.recv(8192).decode("utf-8", errors="replace").strip()
            preview = line if len(line) <= 100 else line[:97] + "..."
            print(f">>> {preview}")
            print(f"<<< {response}\n")
            if delay:
                time.sleep(delay)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=9000)
    parser.add_argument("--delay", type=float, default=0.0, help="Seconds to wait between events")

    parser.add_argument("--file", help="JSON file with a single event object or a list of event objects")
    parser.add_argument("--raw", help="Send this exact text as one line (bypasses JSON construction)")

    parser.add_argument("--agent-id")
    parser.add_argument("--hostname")
    parser.add_argument("--log-source")
    parser.add_argument("--message")
    parser.add_argument("--timestamp", help="ISO-8601; defaults to now (UTC)")
    parser.add_argument("--ip-address")
    parser.add_argument("--process-name")
    parser.add_argument("--pid", type=int)
    parser.add_argument("--severity-hint")
    parser.add_argument("--repeat", type=int, default=1, help="Send the same event N times, 1s apart")

    args = parser.parse_args()

    if args.raw is not None:
        send_lines(args.host, args.port, [args.raw], args.delay)
        return

    events = build_events(args)
    send_lines(args.host, args.port, [json.dumps(event) for event in events], args.delay)


if __name__ == "__main__":
    main()
