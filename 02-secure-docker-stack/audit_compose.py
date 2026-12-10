#!/usr/bin/env python3
"""Audit a Docker Compose project for container hardening gaps, before you deploy it.

It reads the *resolved* configuration from `docker compose config --format json`,
so anchors, extends and variable substitution are already applied and what you
audit is what Docker would run. No daemon is needed.

    python audit_compose.py                     # audit ./compose.yaml
    python audit_compose.py -f other.yaml --public-service web
    python audit_compose.py --from-json resolved.json --json
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys

RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}
DANGEROUS_CAPS = {"ALL", "SYS_ADMIN", "NET_ADMIN", "SYS_PTRACE", "SYS_MODULE", "DAC_READ_SEARCH"}
SENSITIVE_HOST_PATHS = ("/", "/etc", "/proc", "/sys", "/root", "/var/run", "/run", "/boot", "/dev")
SECRET_NAME_HINTS = ("PASSWORD", "SECRET", "TOKEN", "API_KEY", "PRIVATE_KEY", "ACCESS_KEY")


def memory_limit(service: dict):
    limits = service.get("deploy", {}).get("resources", {}).get("limits", {})
    return service.get("mem_limit") or limits.get("memory")


def env_pairs(service: dict) -> list[tuple[str, str | None]]:
    env = service.get("environment") or {}
    if isinstance(env, list):
        return [tuple((item.split("=", 1) + [None])[:2]) for item in env]
    return list(env.items())


def audit_service(name: str, svc: dict, public_services: set[str]) -> list[dict]:
    findings: list[dict] = []

    def add(rule, severity, message, fix):
        findings.append({"rule": rule, "severity": severity, "service": name, "message": message, "remediation": fix})

    if svc.get("privileged"):
        add("DC-001", "critical", "Runs in privileged mode.", "Remove `privileged: true`; add only the specific capability needed.")
    if svc.get("network_mode") == "host":
        add("DC-002", "critical", "Uses the host network.", "Use a user-defined network and publish only required ports.")
    for key in ("pid", "ipc"):
        if svc.get(key) == "host":
            add("DC-003", "high", f"Shares the host {key} namespace.", f"Remove `{key}: host`.")

    for volume in svc.get("volumes", []) or []:
        source = str(volume.get("source", ""))
        if "docker.sock" in source:
            add("DC-004", "critical", "Mounts the Docker socket, which gives control of the host.",
                "Remove it, or use a socket proxy with a read-only allowlist.")
        elif volume.get("type") == "bind" and source.rstrip("/") in SENSITIVE_HOST_PATHS + ("",):
            add("DC-005", "high", f"Bind-mounts the sensitive host path '{source}'.", "Mount only the specific files needed.")
        elif volume.get("type") == "bind" and not volume.get("read_only"):
            add("DC-006", "medium", f"Bind mount '{source}' is writable.", "Add `read_only: true` unless the service must write there.")

    user = str(svc.get("user", "")).split(":")[0]
    if user in ("", "0", "root"):
        add("DC-007", "high", "Runs as root (no `user:` set).", "Set `user: \"<uid>:<gid>\"` to an unprivileged account.")
    if not svc.get("read_only"):
        add("DC-008", "medium", "Root filesystem is writable.", "Set `read_only: true` and mount `tmpfs` for scratch paths.")

    cap_drop = {c.upper() for c in svc.get("cap_drop", []) or []}
    if "ALL" not in cap_drop:
        add("DC-009", "medium", "Linux capabilities are not dropped.", "Set `cap_drop: [ALL]` and add back only what is needed.")
    added = {c.upper() for c in svc.get("cap_add", []) or []} & DANGEROUS_CAPS
    if added:
        add("DC-010", "high", "Adds dangerous capabilities: " + ", ".join(sorted(added)) + ".", "Remove them or choose a narrower capability.")
    if not any("no-new-privileges:true" in opt for opt in svc.get("security_opt", []) or []):
        add("DC-011", "medium", "no-new-privileges is not set.", "Add `security_opt: [\"no-new-privileges:true\"]`.")

    image = str(svc.get("image", ""))
    if image and "@sha256:" not in image:
        tag = image.rsplit(":", 1)[1] if ":" in image.rsplit("/", 1)[-1] else "latest"
        if tag == "latest":
            add("DC-012", "medium", "Image uses the `latest` tag or no tag.", "Pin a specific version tag, or better a digest.")

    if not memory_limit(svc):
        add("DC-013", "low", "No memory limit.", "Set `mem_limit` so one container cannot starve the host.")
    if not svc.get("pids_limit"):
        add("DC-014", "low", "No process limit.", "Set `pids_limit` to contain fork bombs.")
    if not svc.get("healthcheck") or svc["healthcheck"].get("disable"):
        add("DC-015", "low", "No health check.", "Add a `healthcheck` so failures are detected and dependants wait.")

    if svc.get("ports") and name not in public_services:
        published = ", ".join(str(p.get("published")) for p in svc["ports"])
        add("DC-016", "high", f"Publishes host port(s) {published} but is not a public entry point.",
            "Remove `ports:` and let the proxy reach it over an internal network.")

    for key, value in env_pairs(svc):
        if value and any(hint in key.upper() for hint in SECRET_NAME_HINTS):
            add("DC-017", "high", f"Secret-looking variable '{key}' is set in the Compose file.",
                "Use Docker `secrets:` (file-based) and read it from /run/secrets.")
    return findings


def audit(config: dict, public_services: set[str]) -> list[dict]:
    findings: list[dict] = []
    services = config.get("services", {})
    for name, svc in services.items():
        findings += audit_service(name, svc, public_services)

    networks = config.get("networks", {})
    for name, svc in services.items():
        attached = set((svc.get("networks") or {}).keys()) if svc.get("networks") else {"default"}
        if name not in public_services and attached and all(not networks.get(n, {}).get("internal") for n in attached):
            findings.append({"rule": "DC-018", "severity": "low", "service": name,
                             "message": "Only on non-internal networks, so it can reach the internet.",
                             "remediation": "Put backend services on a network with `internal: true`."})
    findings.sort(key=lambda f: (RANK[f["severity"]], f["service"], f["rule"]))
    return findings


def load_config(compose_file: str | None) -> dict:
    command = ["docker", "compose"] + (["-f", compose_file] if compose_file else []) + ["config", "--format", "json"]
    done = subprocess.run(command, capture_output=True, text=True)
    if done.returncode != 0:
        raise RuntimeError(done.stderr.strip() or "docker compose config failed")
    return json.loads(done.stdout)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Audit Docker Compose hardening.")
    parser.add_argument("-f", "--file", help="compose file (default: ./compose.yaml)")
    parser.add_argument("--from-json", help="audit a saved `docker compose config --format json` file")
    parser.add_argument("--public-service", action="append", default=None,
                        help="service allowed to publish ports (repeatable, default: proxy)")
    parser.add_argument("--fail-on", choices=list(RANK), default="high")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    try:
        if args.from_json:
            with open(args.from_json, encoding="utf-8") as handle:
                config = json.load(handle)
        else:
            config = load_config(args.file)
    except (RuntimeError, OSError, json.JSONDecodeError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2

    findings = audit(config, set(args.public_service or ["proxy"]))
    if args.json:
        print(json.dumps(findings, indent=2))
    else:
        for f in findings:
            print(f"[{f['severity'].upper():8}] {f['rule']}  {f['service']}: {f['message']}\n           Fix: {f['remediation']}")
        print(f"\n{len(findings)} finding(s) across {len(config.get('services', {}))} service(s).")
    return 1 if any(RANK[f["severity"]] <= RANK[args.fail_on] for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
