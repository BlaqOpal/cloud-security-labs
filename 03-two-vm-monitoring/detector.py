#!/usr/bin/env python3
"""Detect suspicious SSH activity in logs collected from several hosts.

Reads the per-host `auth.log` files that the collector VM receives over syslog
and applies four rules. The point of central logging is rule DET-003: a single
host sees a few failures, but only the collector can see the same source
address failing against several machines.

    python detector.py /var/log/remote
    python detector.py samples --json
    python detector.py /var/log/remote --alerts-file /var/log/lab-alerts.jsonl   # cron mode
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path

ISO_LINE = re.compile(r"^(?P<ts>\d{4}-\d{2}-\d{2}T\S+) (?P<host>\S+) sshd(?:\[\d+\])?: (?P<msg>.*)$")
CLASSIC_LINE = re.compile(r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2} \d{2}:\d{2}:\d{2}) (?P<host>\S+) sshd(?:\[\d+\])?: (?P<msg>.*)$")
FAILED = re.compile(r"Failed (?:password|publickey|keyboard-interactive/pam) for (?:invalid user )?(?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+)")
ACCEPTED = re.compile(r"Accepted \S+ for (?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+)")

RULES = {
    "DET-001": ("high", "Repeated failed logins from one address against one host"),
    "DET-002": ("high", "One address tried many different usernames"),
    "DET-003": ("high", "One address failed against several hosts"),
    "DET-004": ("critical", "Successful login after a burst of failures"),
}


def parse_timestamp(text: str, year: int) -> datetime:
    """Return a naive UTC datetime. Syslog lines without a year or zone are assumed UTC."""
    if text[:4].isdigit():
        stamp = datetime.fromisoformat(text.replace("Z", "+00:00"))
        return stamp.astimezone(timezone.utc).replace(tzinfo=None)
    return datetime.strptime(f"{year} {' '.join(text.split())}", "%Y %b %d %H:%M:%S")


def parse_line(line: str, year: int) -> dict | None:
    """Return a failed/accepted login event, or None for any other line.

    'Invalid user' lines are ignored on purpose: OpenSSH also logs a 'Failed password'
    line for the same attempt, and counting both would double every failure.
    """
    match = ISO_LINE.match(line) or CLASSIC_LINE.match(line)
    if not match:
        return None
    for kind, pattern in (("failed", FAILED), ("accepted", ACCEPTED)):
        found = pattern.search(match["msg"])
        if found:
            try:
                when = parse_timestamp(match["ts"], year)
            except ValueError:
                return None
            return {"kind": kind, "time": when, "host": match["host"], "user": found["user"], "ip": found["ip"]}
    return None


def peak(items: list[dict], window: timedelta, measure) -> tuple[int, datetime | None, datetime | None]:
    """Largest value of measure(events) over every time window, with that window's first and last time."""
    best: tuple[int, datetime | None, datetime | None] = (0, None, None)
    start = 0
    for end in range(len(items)):
        while items[end]["time"] - items[start]["time"] > window:
            start += 1
        chunk = items[start:end + 1]
        value = measure(chunk)
        if value > best[0]:
            best = (value, chunk[0]["time"], chunk[-1]["time"])
    return best


def failures_per_host(chunk: list[dict]) -> dict[str, int]:
    counts: dict[str, int] = defaultdict(int)
    for event in chunk:
        counts[event["host"]] += 1
    return counts


def analyse(events: list[dict], threshold: int = 5, window_minutes: int = 10,
            spray_users: int = 4, host_min: int = 3) -> list[dict]:
    window = timedelta(minutes=window_minutes)
    failed: dict[str, list[dict]] = defaultdict(list)
    accepted: dict[str, list[dict]] = defaultdict(list)
    for event in sorted(events, key=lambda e: e["time"]):
        (failed if event["kind"] == "failed" else accepted)[event["ip"]].append(event)

    alerts: list[dict] = []

    def add(rule, ip, hosts, count, users, first, last, summary):
        alerts.append({"rule": rule, "severity": RULES[rule][0], "ip": ip, "hosts": sorted(hosts), "count": count,
                       "users": sorted(users), "first_seen": first.isoformat(), "last_seen": last.isoformat(),
                       "summary": summary})

    for ip, fails in failed.items():
        by_host: dict[str, list[dict]] = defaultdict(list)
        for event in fails:
            by_host[event["host"]].append(event)

        for host, items in by_host.items():
            count, first, last = peak(items, window, len)
            if count >= threshold:
                users = {e["user"] for e in items if first <= e["time"] <= last}
                add("DET-001", ip, {host}, count, users, first, last,
                    f"{count} failed logins from {ip} to {host} within {window_minutes} minutes")

        users_seen, first, last = peak(fails, window, lambda c: len({e["user"] for e in c}))
        if users_seen >= spray_users:
            chunk = [e for e in fails if first <= e["time"] <= last]
            add("DET-002", ip, {e["host"] for e in chunk}, len(chunk), {e["user"] for e in chunk}, first, last,
                f"{ip} tried {users_seen} different usernames within {window_minutes} minutes")

        hosts_hit, first, last = peak(fails, window, lambda c: sum(1 for n in failures_per_host(c).values() if n >= host_min))
        if hosts_hit >= 2:
            chunk = [e for e in fails if first <= e["time"] <= last]
            add("DET-003", ip, {e["host"] for e in chunk}, len(chunk), {e["user"] for e in chunk}, first, last,
                f"{ip} had {host_min}+ failures on {hosts_hit} different hosts within {window_minutes} minutes")

        for login in accepted.get(ip, []):
            before = [e for e in by_host.get(login["host"], []) if login["time"] - window <= e["time"] <= login["time"]]
            if len(before) >= threshold:
                add("DET-004", ip, {login["host"]}, len(before), {login["user"]}, before[0]["time"], login["time"],
                    f"{ip} logged in as '{login['user']}' on {login['host']} after {len(before)} failures: treat as compromised")

    alerts.sort(key=lambda a: (a["severity"] != "critical", a["first_seen"], a["rule"]))
    return alerts


def alert_key(alert: dict) -> str:
    return "|".join([alert["rule"], alert["ip"], ",".join(alert["hosts"]), alert["first_seen"]])


def load_events(paths: list[str], year: int) -> list[dict]:
    files: list[Path] = []
    for path in map(Path, paths):
        files += sorted(path.rglob("auth.log")) if path.is_dir() else [path]
    events = []
    for file in files:
        with file.open(encoding="utf-8", errors="replace") as handle:
            events += [e for e in (parse_line(line.rstrip("\n"), year) for line in handle) if e]
    return events


def append_new(alerts: list[dict], alerts_file: Path) -> list[dict]:
    """Append alerts not already in the JSON-lines file, so cron runs never repeat themselves."""
    known = set()
    if alerts_file.exists():
        for line in alerts_file.read_text(encoding="utf-8").splitlines():
            try:
                known.add(alert_key(json.loads(line)))
            except (ValueError, KeyError):
                continue
    fresh = [a for a in alerts if alert_key(a) not in known]
    if fresh:
        with alerts_file.open("a", encoding="utf-8") as handle:
            handle.writelines(json.dumps(a) + "\n" for a in fresh)
    return fresh


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Detect suspicious SSH activity across collected logs.")
    parser.add_argument("paths", nargs="+", help="log files or directories containing auth.log files")
    parser.add_argument("--year", type=int, default=datetime.now().year, help="year for syslog lines that have none")
    parser.add_argument("--threshold", type=int, default=5, help="failures that count as a burst (DET-001, DET-004)")
    parser.add_argument("--window", type=int, default=10, help="window in minutes")
    parser.add_argument("--spray-users", type=int, default=4, help="distinct usernames that count as spraying")
    parser.add_argument("--host-min", type=int, default=3, help="failures per host that count for DET-003")
    parser.add_argument("--alerts-file", type=Path, help="append new alerts here as JSON lines (for cron)")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    try:
        events = load_events(args.paths, args.year)
    except OSError as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    alerts = analyse(events, args.threshold, args.window, args.spray_users, args.host_min)
    shown = append_new(alerts, args.alerts_file) if args.alerts_file else alerts

    if args.json:
        print(json.dumps(shown, indent=2))
    else:
        for a in shown:
            print(f"[{a['severity'].upper():8}] {a['rule']}  {a['summary']}")
            print(f"           hosts: {', '.join(a['hosts'])}   users: {', '.join(a['users'])}")
        print(f"\n{len(shown)} alert(s) from {len(events)} login events.")
    return 1 if shown else 0


if __name__ == "__main__":
    sys.exit(main())
