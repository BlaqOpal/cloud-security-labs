#!/usr/bin/env python3
"""Create the monitoring lab: one collector VM and one to three target VMs.

    python launch.py                 # collector + 1 target
    python launch.py --targets 2     # collector + 2 targets (enables cross-host detection)
    python launch.py --destroy       # delete every VM this script created

Order matters: the collector starts first because the targets need its IP address
in their log-forwarding config, and the collector then opens port 514 only for
each target's address. Finally a harmless marker message is sent through the
pipeline to prove that logs really arrive.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import re
import shutil
import subprocess
import sys
import uuid
from pathlib import Path

HERE = Path(__file__).resolve().parent
KEY_PATTERN = re.compile(r"(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp\d+) [A-Za-z0-9+/=]+( .*)?")
MAX_TARGETS = 3


def find_public_key(explicit: str | None = None) -> str:
    candidates = [Path(explicit).expanduser()] if explicit else [
        Path.home() / ".ssh" / "id_ed25519.pub", Path.home() / ".ssh" / "id_rsa.pub"]
    for path in candidates:
        if path.is_file():
            return path.read_text(encoding="utf-8").strip()
    raise FileNotFoundError("No SSH public key found. Create one with: ssh-keygen -t ed25519")


def render(template: str, public_key: str, collector_ip: str | None = None) -> str:
    """Fill the placeholders after validating them, so nothing unexpected reaches the YAML."""
    key = public_key.strip()
    if "\n" in key or not KEY_PATTERN.fullmatch(key):
        raise ValueError("That does not look like a single SSH public key line.")
    out = template.replace("__SSH_PUBLIC_KEY__", json.dumps(key))
    if "__COLLECTOR_IP__" in out:
        if collector_ip is None:
            raise ValueError("This template needs the collector IP address.")
        out = out.replace("__COLLECTOR_IP__", str(ipaddress.IPv4Address(collector_ip)))  # raises on anything else
    return out


def vm_names(prefix: str, targets: int) -> tuple[str, list[str]]:
    if not 1 <= targets <= MAX_TARGETS:
        raise ValueError(f"--targets must be between 1 and {MAX_TARGETS}")
    return f"{prefix}collector", [f"{prefix}target{n:02d}" for n in range(1, targets + 1)]


def vm_ip(info_json: str, name: str) -> str | None:
    addresses = json.loads(info_json).get("info", {}).get(name, {}).get("ipv4", [])
    return addresses[0] if addresses else None


def firewall_command(target_ip: str) -> list[str]:
    ip = str(ipaddress.IPv4Address(target_ip))
    return ["sudo", "ufw", "allow", "from", ip, "to", "any", "port", "514", "proto", "tcp"]


def new_marker() -> str:
    return f"lab3-check-{uuid.uuid4().hex[:12]}"


def wait_for_marker_script(marker: str, attempts: int = 15) -> str:
    """One shell loop, so the check uses a single SSH connection."""
    if not re.fullmatch(r"lab3-check-[0-9a-f]{12}", marker):
        raise ValueError("unexpected marker")
    return f"for i in $(seq {attempts}); do grep -rlF {marker} /var/log/remote && exit 0; sleep 2; done; exit 1"


def run(command: list[str], check: bool = True, capture: bool = False) -> subprocess.CompletedProcess:
    print("$", " ".join(command))
    return subprocess.run(command, check=check, text=True, capture_output=capture)


def launch_vm(name: str, config: Path, args) -> str:
    run(["multipass", "launch", "24.04", "--name", name, "--cpus", "1", "--memory", args.memory, "--disk", "6G",
         "--cloud-init", str(config)])
    run(["multipass", "exec", name, "--", "cloud-init", "status", "--wait"])
    info = run(["multipass", "info", name, "--format", "json"], capture=True)
    ip = vm_ip(info.stdout, name)
    if not ip:
        raise RuntimeError(f"{name} has no IPv4 address yet")
    return ip


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Two-VM log collection lab with Multipass.")
    parser.add_argument("--targets", type=int, default=1)
    parser.add_argument("--prefix", default="lab3-", help="VM name prefix")
    parser.add_argument("--memory", default="1G")
    parser.add_argument("--key", help="path to your SSH public key (default: ~/.ssh/id_ed25519.pub)")
    parser.add_argument("--destroy", action="store_true", help="delete and purge the lab VMs")
    args = parser.parse_args(argv)

    if shutil.which("multipass") is None:
        print("error: multipass is not installed. See https://multipass.run/install", file=sys.stderr)
        return 2
    try:
        collector, targets = vm_names(args.prefix, args.targets if not args.destroy else MAX_TARGETS)
    except ValueError as error:
        print(f"error: {error}", file=sys.stderr)
        return 2

    if args.destroy:
        for name in [collector] + targets:
            run(["multipass", "delete", name, "--purge"], check=False)
        return 0

    try:
        key = find_public_key(args.key)
        # Written next to this script: a snap-installed Multipass can only read non-hidden files under your home.
        collector_cfg = HERE / "rendered-collector.yaml"
        collector_cfg.write_text(render((HERE / "collector-cloud-init.yaml").read_text(encoding="utf-8"), key), encoding="utf-8")
    except (FileNotFoundError, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2

    collector_ip = launch_vm(collector, collector_cfg, args)
    run(["multipass", "transfer", str(HERE / "detector.py"), f"{collector}:/tmp/lab_detector.py"])
    run(["multipass", "exec", collector, "--", "sudo", "install", "-m", "0755", "/tmp/lab_detector.py", "/usr/local/bin/lab_detector.py"])

    target_ips: dict[str, str] = {}
    for name in targets:
        cfg = HERE / f"rendered-{name.removeprefix(args.prefix)}.yaml"
        cfg.write_text(render((HERE / "target-cloud-init.yaml").read_text(encoding="utf-8"), key, collector_ip), encoding="utf-8")
        target_ips[name] = launch_vm(name, cfg, args)
        run(["multipass", "exec", collector, "--"] + firewall_command(target_ips[name]))

    print("\nChecking that logs flow from each target to the collector...")
    failures = 0
    for name in targets:
        marker = new_marker()
        run(["multipass", "exec", name, "--", "logger", "-p", "auth.notice", "-t", "lab3check", marker])
        done = run(["multipass", "exec", collector, "--", "sudo", "bash", "-c", wait_for_marker_script(marker)],
                   check=False, capture=True)
        ok = done.returncode == 0
        failures += not ok
        print(f"[{'PASS' if ok else 'FAIL'}] {name} ({target_ips[name]}) -> {collector}: " +
              (done.stdout.strip() or "marker did not arrive within 30 seconds"))

    print(f"\nCollector: ssh ops@{collector_ip}")
    for name, ip in target_ips.items():
        print(f"{name}: ssh ops@{ip}")
    print("Remove everything with: python launch.py --destroy")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
