#!/usr/bin/env python3
"""Create the local TLS certificate and the app secret the stack needs.

    python setup.py                    # certificate for localhost
    python setup.py --ip 192.168.64.5  # also valid for a Multipass VM address
    python setup.py --force            # regenerate both

Neither file is committed (see .gitignore). They are made readable by the
container users because the lab bind-mounts them; real deployments should use a
certificate manager and an orchestrator's secret store instead.
"""
from __future__ import annotations

import argparse
import secrets
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
CERT_DIR = HERE / "certs"
SECRET_FILE = HERE / "secrets" / "app_secret.txt"


def new_secret() -> str:
    return secrets.token_urlsafe(48)  # 64 chars: long enough for Django's SECRET_KEY check


def san_list(names: list[str], ips: list[str]) -> str:
    return ",".join([f"DNS:{n}" for n in names] + [f"IP:{i}" for i in ips])


def openssl_command(cert: Path, key: Path, san: str, days: int = 30) -> list[str]:
    return ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-sha256", "-days", str(days),
            "-keyout", str(key), "-out", str(cert), "-subj", "/CN=localhost", "-addext", f"subjectAltName={san}"]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Create lab certificate and secret.")
    parser.add_argument("--ip", action="append", default=[], help="extra IP address for the certificate (repeatable)")
    parser.add_argument("--dns", action="append", default=[], help="extra DNS name for the certificate (repeatable)")
    parser.add_argument("--force", action="store_true", help="overwrite existing files")
    args = parser.parse_args(argv)

    cert, key = CERT_DIR / "cert.pem", CERT_DIR / "key.pem"
    CERT_DIR.mkdir(exist_ok=True)
    SECRET_FILE.parent.mkdir(exist_ok=True)

    if args.force or not (cert.exists() and key.exists()):
        if shutil.which("openssl") is None:
            print("error: openssl not found. Install it, or generate the files with Docker:\n"
                  "  docker run --rm -v \"$PWD/certs:/certs\" alpine/openssl req -x509 -newkey rsa:2048 -nodes "
                  "-days 30 -keyout /certs/key.pem -out /certs/cert.pem -subj /CN=localhost "
                  "-addext subjectAltName=DNS:localhost,IP:127.0.0.1", file=sys.stderr)
            return 2
        san = san_list(["localhost"] + args.dns, ["127.0.0.1"] + args.ip)
        subprocess.run(openssl_command(cert, key, san), check=True, capture_output=True)
        cert.chmod(0o644)
        key.chmod(0o644)  # lab only: the nginx user must read the bind-mounted key
        print(f"Created {cert.relative_to(HERE)} and {key.relative_to(HERE)} (valid {san})")
    else:
        print("Certificate exists (use --force to replace).")

    if args.force or not SECRET_FILE.exists():
        SECRET_FILE.write_text(new_secret(), encoding="utf-8")
        SECRET_FILE.chmod(0o644)
        print(f"Created {SECRET_FILE.relative_to(HERE)}")
    else:
        print("Secret exists (use --force to replace).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
