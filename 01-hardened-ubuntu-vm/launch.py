#!/usr/bin/env python3
"""Launch (or destroy) the hardened Ubuntu VM with Multipass, then verify it.

    python launch.py                      # create VM "hardened01" and run the verifier
    python launch.py --name web01 --memory 2G
    python launch.py --destroy            # delete the VM and purge it

Works on Windows, macOS and Linux because it only needs Python and the
`multipass` command.
"""
from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
TEMPLATE = HERE / "cloud-init.yaml"
# Multipass installed as a snap can only read files under your home directory,
# and not hidden folders, so the rendered file is written next to this script.
RENDERED = HERE / "rendered-cloud-init.yaml"
PLACEHOLDER = "__SSH_PUBLIC_KEY__"
KEY_PATTERN = re.compile(r"(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp\d+) [A-Za-z0-9+/=]+( .*)?")


def find_public_key(explicit: str | None = None) -> str:
    candidates = [Path(explicit).expanduser()] if explicit else [
        Path.home() / ".ssh" / "id_ed25519.pub", Path.home() / ".ssh" / "id_rsa.pub"]
    for path in candidates:
        if path.is_file():
            return path.read_text(encoding="utf-8").strip()
    raise FileNotFoundError("No SSH public key found. Create one with: ssh-keygen -t ed25519")


def render(template: str, public_key: str) -> str:
    key = public_key.strip()
    if "\n" in key or not KEY_PATTERN.fullmatch(key):
        raise ValueError("That does not look like a single SSH public key line.")
    if PLACEHOLDER not in template:
        raise ValueError(f"Template has no {PLACEHOLDER} placeholder.")
    return template.replace(PLACEHOLDER, json.dumps(key))  # JSON string = safely quoted YAML


def launch_command(name: str, cpus: int, memory: str, disk: str, cloud_init: Path, image: str = "24.04") -> list[str]:
    return ["multipass", "launch", image, "--name", name, "--cpus", str(cpus), "--memory", memory,
            "--disk", disk, "--cloud-init", str(cloud_init)]


def vm_ip(info_json: str, name: str) -> str | None:
    addresses = json.loads(info_json).get("info", {}).get(name, {}).get("ipv4", [])
    return addresses[0] if addresses else None


def run(command: list[str], check: bool = True) -> subprocess.CompletedProcess:
    print("$", " ".join(command))
    return subprocess.run(command, check=check, text=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Hardened Ubuntu VM with Multipass.")
    parser.add_argument("--name", default="hardened01")
    parser.add_argument("--cpus", type=int, default=1)
    parser.add_argument("--memory", default="1G")
    parser.add_argument("--disk", default="8G")
    parser.add_argument("--key", help="path to your SSH public key (default: ~/.ssh/id_ed25519.pub)")
    parser.add_argument("--destroy", action="store_true", help="delete and purge the VM")
    args = parser.parse_args(argv)

    if shutil.which("multipass") is None:
        print("error: multipass is not installed. See https://multipass.run/install", file=sys.stderr)
        return 2

    if args.destroy:
        run(["multipass", "delete", args.name, "--purge"])
        return 0

    try:
        RENDERED.write_text(render(TEMPLATE.read_text(encoding="utf-8"), find_public_key(args.key)), encoding="utf-8")
    except (FileNotFoundError, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2

    run(launch_command(args.name, args.cpus, args.memory, args.disk, RENDERED))
    run(["multipass", "exec", args.name, "--", "cloud-init", "status", "--wait"])
    run(["multipass", "transfer", str(HERE / "verify_hardening.py"), f"{args.name}:/tmp/verify_hardening.py"])
    verdict = run(["multipass", "exec", args.name, "--", "sudo", "python3", "/tmp/verify_hardening.py"], check=False)

    info = subprocess.run(["multipass", "info", args.name, "--format", "json"], capture_output=True, text=True)
    ip = vm_ip(info.stdout, args.name) if info.returncode == 0 else None
    if ip:
        print(f"\nVM ready. Log in with:  ssh ops@{ip}")
    print("Remove it with:  python launch.py --destroy" + (f" --name {args.name}" if args.name != "hardened01" else ""))
    return verdict.returncode


if __name__ == "__main__":
    sys.exit(main())
