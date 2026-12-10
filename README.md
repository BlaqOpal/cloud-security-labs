# Cloud Security Labs

[![tests](https://github.com/YOUR-USERNAME/cloud-security-labs/actions/workflows/tests.yml/badge.svg)](https://github.com/YOUR-USERNAME/cloud-security-labs/actions/workflows/tests.yml)

Hands-on labs on Ubuntu, Multipass and Docker. Each lab is infrastructure as code, comes with an automated check that proves it works, and ends with exercises where you attack your own setup.

| Lab | You build | You prove it with |
|-----|-----------|-------------------|
| [01 Hardened Ubuntu VM](01-hardened-ubuntu-vm) | A locked-down Ubuntu 24.04 server from one cloud-init file | `verify_hardening.py`, 24 checks inside the VM |
| [02 Secure Docker stack](02-secure-docker-stack) | Django API behind a hardened nginx proxy | `audit_compose.py` before deploy, `smoke_test.py` after |
| [03 Two-VM monitoring](03-two-vm-monitoring) | A collector VM that receives logs from target VMs, plus a cross-host SSH attack detector | A marker message through the pipeline, and `detector.py` on sample and live logs |

## Order

1. Do Lab 01 first. It teaches the host layer: SSH, firewall, patching, auditing.
2. Do Lab 02 next. It teaches the container layer on top.
3. Do Lab 03 last. It teaches monitoring: central logs and detection.
4. Write up each lab: what you built, what the checks showed, what you broke on purpose, what you changed.

## Planned

- **Lab 04: Docker host hardening.** Rootless Docker, Docker Bench for Security and AppArmor.
- **Lab 05: CI for security.** GitHub Actions running the audit, Trivy and the tests on every push.

## What has been tested

All three labs have unit tests that run with plain Python, no VM and no Docker daemon. The VM boot and container start-up are the parts to run yourself; each lab README says exactly what is verified and what is not.

## Requirements

Python 3.9+ (`pip install pyyaml` for the Lab 01 and 03 tests, `pip install Django` for Lab 02), [Multipass](https://multipass.run/install), Docker (inside a VM or on your machine), and an SSH key (`ssh-keygen -t ed25519`).

## Responsible use

The labs create virtual machines and containers on your own computer. Only test against the lab systems you create. Example addresses use reserved documentation ranges.

## Related

[security-tools-python](https://github.com/YOUR-USERNAME/security-tools-python): the Python security tools.

## License

MIT
