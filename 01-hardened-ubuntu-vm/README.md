# Lab 1: Hardened Ubuntu VM with Multipass

Build an Ubuntu 24.04 server that is locked down from first boot, then prove it with an automated check. Everything is code: one `cloud-init.yaml` describes the server, and `verify_hardening.py` tests the result.

## What you build

| Control | How | Why |
|---------|-----|-----|
| Key-only SSH, no root login, 3 attempts | `sshd_config.d/99-hardening.conf` | Removes password guessing as an attack path |
| Firewall, default deny | `ufw` with `limit 22/tcp` | Only SSH is reachable, and it is rate limited |
| Brute-force bans | `fail2ban` reading the systemd journal | Bans an IP for 1 hour after 3 failures in 10 minutes |
| Automatic security patches | `unattended-upgrades` | Closes known holes without manual work |
| Kernel network hardening | `/etc/sysctl.d/99-hardening.conf` | SYN cookies, no redirects, no source routing, ASLR |
| Audit trail | `auditd` watching passwd, shadow, sudoers, sshd config | You can see who changed account and SSH settings |
| No root password | `passwd -l root` | Root can only be reached through sudo |

## Requirements

- [Multipass](https://multipass.run/install) (Windows, macOS or Linux)
- Python 3.9+ on your computer
- An SSH key. Create one if needed: `ssh-keygen -t ed25519`

## Run it

```bash
python launch.py                 # creates VM "hardened01", waits for setup, runs the verifier
python launch.py --destroy       # deletes it when you are done
```

`launch.py` reads `~/.ssh/id_ed25519.pub`, injects it into the cloud-init file, launches the VM, copies `verify_hardening.py` inside and runs it as root. Setup takes a few minutes because it installs packages. A passing run ends with `N/N checks passed`.

## Try to break it (this is the useful part)

Run these from your computer, using the IP printed at the end (`multipass info hardened01`).

1. **Password login must fail.** `ssh -o PreferredAuthentications=password -o PubkeyAuthentication=no ops@IP` should be refused.
2. **Root login must fail.** `ssh root@IP` should be refused.
3. **Trigger fail2ban.** Run `ssh wronguser@IP` four or five times, then inside the VM run `sudo fail2ban-client status sshd` and find your IP in the banned list. Unban it with `sudo fail2ban-client unban IP`.
4. **See the firewall.** `multipass exec hardened01 -- sudo ufw status verbose`
5. **Cause drift on purpose.** Inside the VM run `sudo ufw disable`, then re-run the verifier. Three checks should fail. Fix it with `sudo ufw enable`.
6. **Read the audit log.** `sudo ausearch -k identity` after changing a user.

Write down what you saw in each case. That becomes your lab report.

## Design notes

- The `ubuntu` user stays in `AllowUsers` because Multipass connects as `ubuntu`. Removing it would lock Multipass out of its own VM.
- fail2ban uses `backend = systemd` so it reads the journal directly and does not depend on `/var/log/auth.log` existing.
- `sshd -t` runs before the SSH restart, so a typo in the config cannot lock you out.
- `ufw limit` throttles repeated connections. If you open many SSH sessions in a few seconds you may see delays.
- The `ops` user has passwordless sudo, which is normal for key-only cloud servers. A production setup would add a second factor or short-lived credentials.

## Files

| File | Purpose |
|------|---------|
| `cloud-init.yaml` | The server definition |
| `launch.py` | Cross-platform launcher: render, launch, verify, destroy |
| `verify_hardening.py` | 24 checks that run inside the VM; exit 1 if any fail |
| `test_lab01.py` | 24 unit tests (run with `python -m unittest`, no VM needed) |

## What was and was not tested

Tested without a VM: all unit tests, `yamllint`, the rendered cloud-init parses as valid YAML, every setting the verifier checks is actually set in the cloud-init file (a test fails if they drift apart), and the launcher refuses to run without Multipass.

Not tested: a real boot. The first time you run `launch.py` is the first real run. If a check fails, the verifier tells you which one, and that is worth fixing in the config and noting in your write-up.

## Skills shown

Infrastructure as code with cloud-init, Linux hardening (SSH, UFW, fail2ban, sysctl, auditd), VM automation with Multipass, writing a compliance checker, testing with fakes.

## Extensions

- Add a CIS-style score and map each check to a CIS Ubuntu benchmark ID.
- Add AppArmor and `lynis audit system` and compare the scores before and after hardening.
- Run the verifier from your computer over SSH instead of copying it in.
- Ship `auditd` and `auth` logs to a second VM (see Lab 3).
