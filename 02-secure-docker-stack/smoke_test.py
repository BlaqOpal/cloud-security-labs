#!/usr/bin/env python3
"""Black-box checks against a running stack (after `docker compose up -d`).

    python smoke_test.py                       # https://localhost
    python smoke_test.py --host 192.168.64.5   # a Multipass VM running the stack

Uses only the standard library. The self-signed certificate is accepted on
purpose because this is a lab; never do that against a production site.
"""
from __future__ import annotations

import argparse
import http.client
import json
import socket
import ssl
import sys

REQUIRED_HEADERS = {
    "strict-transport-security": None,
    "x-content-type-options": "nosniff",
    "x-frame-options": "deny",
    "referrer-policy": "no-referrer",
    "content-security-policy": None,
}


def check_security_headers(headers: dict[str, str]) -> list[tuple[str, bool, str]]:
    lowered = {k.lower(): v for k, v in headers.items()}
    results = []
    for name, wanted in REQUIRED_HEADERS.items():
        value = lowered.get(name)
        ok = value is not None and (wanted is None or value.lower() == wanted)
        results.append((f"header {name}", ok, value or "missing"))
    return results


def check_no_version_leak(headers: dict[str, str]) -> tuple[str, bool, str]:
    lowered = {k.lower(): v for k, v in headers.items()}
    leaks = []
    for name in ("server", "x-powered-by"):
        value = lowered.get(name, "")
        if value and (any(ch.isdigit() for ch in value) or "gunicorn" in value.lower()):
            leaks.append(f"{name}: {value}")
    return ("no version in Server header", not leaks, "; ".join(leaks) or lowered.get("server", "(none)"))


def https_request(host: str, port: int, method: str, path: str, body: bytes | None = None):
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE  # lab only: self-signed certificate
    conn = http.client.HTTPSConnection(host, port, context=context, timeout=5)
    conn.request(method, path, body=body, headers={"Content-Type": "application/json"} if body else {})
    response = conn.getresponse()
    data = response.read()
    return response, data, conn


def run(host: str, http_port: int, https_port: int, backend_port: int) -> list[tuple[str, bool, str]]:
    results: list[tuple[str, bool, str]] = []

    plain = http.client.HTTPConnection(host, http_port, timeout=5)
    plain.request("GET", "/")
    redirect = plain.getresponse()
    location = redirect.getheader("Location", "")
    results.append(("HTTP redirects to HTTPS", redirect.status == 301 and location.startswith("https://"), f"{redirect.status} {location}"))

    response, data, conn = https_request(host, https_port, "GET", "/")
    results.append(("HTTPS returns 200 JSON", response.status == 200 and json.loads(data).get("status") == "ok", str(response.status)))
    version = conn.sock.version() if conn.sock else "unknown"
    results.append(("TLS 1.2 or newer", version in ("TLSv1.2", "TLSv1.3"), version))
    headers = dict(response.getheaders())
    results += check_security_headers(headers)
    results.append(check_no_version_leak(headers))

    info, info_body, _ = https_request(host, https_port, "GET", "/info")
    results.append(("debug off, no secrets exposed", info.status == 200 and json.loads(info_body).get("debug") is False
                    and "secret" not in info_body.decode().lower(), str(info.status)))

    missing, missing_body, _ = https_request(host, https_port, "GET", "/no-such-page")
    leaked = any(word in missing_body.decode(errors="replace") for word in ("Traceback", "URLconf", "DEBUG = True"))
    results.append(("404 page leaks no debug details", missing.status == 404 and not leaked, str(missing.status)))

    big, _, _ = https_request(host, https_port, "POST", "/echo", body=b'{"a":"' + b"x" * 100_000 + b'"}')
    results.append(("oversized body rejected (413)", big.status == 413, str(big.status)))

    codes = [https_request(host, https_port, "GET", "/")[0].status for _ in range(60)]
    results.append(("rate limiting returns 429", 429 in codes, f"{codes.count(429)} of 60 limited"))

    try:
        socket.create_connection((host, backend_port), timeout=2).close()
        results.append((f"backend port {backend_port} not reachable", False, "connection succeeded"))
    except OSError:
        results.append((f"backend port {backend_port} not reachable", True, "connection refused"))
    return results


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Smoke-test the secure stack.")
    parser.add_argument("--host", default="localhost")
    parser.add_argument("--http-port", type=int, default=80)
    parser.add_argument("--https-port", type=int, default=443)
    parser.add_argument("--backend-port", type=int, default=8000)
    args = parser.parse_args(argv)

    try:
        results = run(args.host, args.http_port, args.https_port, args.backend_port)
    except OSError as error:
        print(f"error: could not reach the stack on {args.host}: {error}\nIs it running? Try: docker compose up -d", file=sys.stderr)
        return 2
    for name, ok, detail in results:
        print(f"[{'PASS' if ok else 'FAIL'}] {name:<34} {detail}")
    passed = sum(ok for _, ok, _ in results)
    print(f"\n{passed}/{len(results)} checks passed.")
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
