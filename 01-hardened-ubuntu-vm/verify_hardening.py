#!/usr/bin/env python3
"""Verify an Ubuntu host against the hardening baseline from cloud-init.yaml.

Run it as root *inside* the VM (launch.py copies it there and does this for you).
All system access goes through a `Host` object, so the checks themselves are
plain functions that are unit tested with canned command output.
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from dataclasses import asdict, dataclass
from pathlib import Path

EXPECTED_SSHD = {
    "permitrootlogin": "no",
    "passwordauthentication": "no",
    "kbdinteractiveauthentication": "no",
    "pubkeyauthentication": "yes",
    "x11forwarding": "no",
}
MAX_AUTH_TRIES = 3
EXPECTED_SYSCTL = {
    "net.ipv4.conf.all.rp_filter": "1",
    "net.ipv4.conf.all.accept_redirects": "0",
    "net.ipv4.conf.all.send_redirects": "0",
    "net.ipv4.conf.all.accept_source_route": "0",
    "net.ipv4.tcp_syncookies": "1",
    "net.ipv4.icmp_echo_ignore_broadcasts": "1",
    "kernel.randomize_va_space": "2",
    "kernel.kptr_restrict": "2",
}
ALLOWED_PUBLIC_PORTS = {22}


@dataclass
class Result:
    name: str
    ok: bool
    detail: str


class Host:
    """Real system access. Tests replace this with a fake."""

    def run(self, command: list[str]) -> str:
        done = subprocess.run(command, capture_output=True, text=True, check=False)
        return done.stdout.strip()

    def read(self, path: str) -> str:
        try:
            return Path(path).read_text(encoding="utf-8")
        except OSError:
            return ""


# ----------------------------------------------------------------- checks ----
def check_sshd(host: Host) -> list[Result]:
    config = {}
    for line in host.run(["sshd", "-T"]).splitlines():
        key, _, value = line.partition(" ")
        config[key.lower()] = value.strip().lower()
    results = []
    for key, wanted in EXPECTED_SSHD.items():
        got = config.get(key, "missing")
        results.append(Result(f"sshd {key}", got == wanted, f"{got} (want {wanted})"))
    tries = config.get("maxauthtries", "")
    ok = tries.isdigit() and int(tries) <= MAX_AUTH_TRIES
    results.append(Result("sshd maxauthtries", ok, f"{tries or 'missing'} (want <= {MAX_AUTH_TRIES})"))
    return results


def parse_ufw(status: str) -> tuple[bool, bool, set[int]]:
    active = bool(re.search(r"^Status:\s+active", status, re.M))
    default_deny = bool(re.search(r"^Default:\s+deny \(incoming\)", status, re.M))
    ports = {int(m.group(1)) for m in re.finditer(r"^(\d+)(?:/\w+)?(?: \(v6\))?\s+(?:ALLOW|LIMIT)\s+IN", status, re.M)}
    return active, default_deny, ports


def check_firewall(host: Host) -> list[Result]:
    active, default_deny, ports = parse_ufw(host.run(["ufw", "status", "verbose"]))
    extra = sorted(ports - ALLOWED_PUBLIC_PORTS)
    return [
        Result("ufw active", active, "active" if active else "inactive"),
        Result("ufw default deny incoming", default_deny, "deny" if default_deny else "not deny"),
        Result("ufw only allows SSH", not extra and 22 in ports,
               f"allowed ports: {sorted(ports) or 'none'}" + (f", unexpected {extra}" if extra else "")),
    ]


def check_services(host: Host) -> list[Result]:
    results = []
    for service in ("fail2ban", "auditd"):
        state = host.run(["systemctl", "is-active", service]) or "unknown"
        results.append(Result(f"{service} running", state == "active", state))
    jail = host.run(["fail2ban-client", "status", "sshd"])
    results.append(Result("fail2ban sshd jail enabled", "Status for the jail: sshd" in jail,
                          "jail present" if "Status for the jail: sshd" in jail else "jail missing"))
    rules = host.run(["auditctl", "-l"])
    results.append(Result("auditd identity rules loaded", "-k identity" in rules,
                          "loaded" if "-k identity" in rules else "not loaded"))
    return results


def check_updates(host: Host) -> list[Result]:
    conf = host.read("/etc/apt/apt.conf.d/20auto-upgrades")
    ok = bool(re.search(r'Unattended-Upgrade\s+"1"', conf))
    return [Result("unattended upgrades enabled", ok, "enabled" if ok else "disabled")]


def check_sysctl(host: Host) -> list[Result]:
    results = []
    for key, wanted in EXPECTED_SYSCTL.items():
        got = host.run(["sysctl", "-n", key]) or "missing"
        results.append(Result(f"sysctl {key}", got == wanted, f"{got} (want {wanted})"))
    return results


def check_root_locked(host: Host) -> list[Result]:
    fields = host.run(["passwd", "-S", "root"]).split()
    state = fields[1] if len(fields) > 1 else "unknown"
    return [Result("root password locked", state in ("L", "LK"), f"state {state}")]


def public_ports(ss_output: str) -> set[int]:
    ports = set()
    for line in ss_output.splitlines():
        parts = line.split()
        if len(parts) < 4:
            continue
        address, _, port = parts[3].rpartition(":")
        if address.startswith("127.") or address in ("[::1]", "::1"):
            continue
        if port.isdigit():
            ports.add(int(port))
    return ports


def check_listeners(host: Host) -> list[Result]:
    ports = public_ports(host.run(["ss", "-tlnH"]))
    extra = sorted(ports - ALLOWED_PUBLIC_PORTS)
    return [Result("only SSH listens publicly", not extra,
                   f"public ports: {sorted(ports) or 'none'}" + (f", unexpected {extra}" if extra else ""))]


CHECKS = (check_sshd, check_firewall, check_services, check_updates, check_sysctl, check_root_locked, check_listeners)


def run_checks(host: Host) -> list[Result]:
    results: list[Result] = []
    for check in CHECKS:
        results.extend(check(host))
    return results


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify the Ubuntu hardening baseline.")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    results = run_checks(Host())
    passed = sum(r.ok for r in results)
    if args.json:
        print(json.dumps({"passed": passed, "total": len(results), "results": [asdict(r) for r in results]}, indent=2))
    else:
        for r in results:
            print(f"[{'PASS' if r.ok else 'FAIL'}] {r.name:<34} {r.detail}")
        print(f"\n{passed}/{len(results)} checks passed.")
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
