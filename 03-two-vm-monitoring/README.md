# Lab 3: Two-VM Log Collection and Detection

One VM collects authentication logs from another and a Python detector looks for attacks in them. The value of central logging is the rule a single server cannot run: the same source address failing against several machines.

```
 target01 ──┐   rsyslog, TCP 514 (auth logs only)
 target02 ──┼──────────────────────────────────►  collector
            │                                      /var/log/remote/<sender-ip>/auth.log
            │                                      detector.py every 5 minutes (cron)
            │                                      /var/log/lab-alerts.jsonl
```

## What you build

| Part | How | Why |
|------|-----|-----|
| Log forwarding | `rsyslog` on each target sends `auth` and `authpriv` messages to the collector | Logs survive if a target is wiped or tampered with |
| Reliable delivery | Disk-assisted queue with unlimited retry | A collector restart does not lose lines |
| Narrow firewall | The collector allows port 514 only from each target's own IP | The log port is not open to the network |
| Safe storage layout | Folder per sender, named by the connection's IP address | The sender's self-reported hostname never becomes part of a file path |
| Detection | `detector.py` with four rules | See below |
| Alert delivery | Cron job appends each new alert once to `lab-alerts.jsonl` | No repeated alerts |
| Proof it works | The launcher sends a harmless marker message and waits for it on the collector | You know the pipeline is live before you rely on it |

### Detection rules

| Rule | Severity | Fires when |
|------|----------|------------|
| DET-001 | high | 5+ failed logins from one address against one host in 10 minutes |
| DET-002 | high | One address tries 4+ different usernames in 10 minutes |
| DET-003 | high | One address has 3+ failures on **2 or more hosts** in 10 minutes (needs central logs) |
| DET-004 | critical | A successful login follows a burst of failures from the same address |

All thresholds are options (`--threshold`, `--window`, `--spray-users`, `--host-min`).

## Try the detector first (no VMs needed)

```bash
python detector.py samples --year 2026
python -m unittest -v        # needs: pip install pyyaml
```

The sample logs contain one noisy address (`203.0.113.50`, which triggers all four rules) and two harmless ones (a normal login with one typo, and two failures below the threshold). A good detector reports the first and stays silent about the others.

## Run the lab

Requirements: [Multipass](https://multipass.run/install), Python 3.9+, an SSH key (`ssh-keygen -t ed25519`).

```bash
python launch.py --targets 2      # collector + two targets; two targets let DET-003 fire
python launch.py --destroy        # remove everything when you are done
```

The launcher starts the collector, then each target (which needs the collector's IP), opens port 514 for each target address, installs the detector, and ends with a `PASS` or `FAIL` line per target for the marker test.

## Exercises

All of these are against your own lab VMs.

1. **Read the pipeline.** On the collector: `sudo ls -R /var/log/remote` and `sudo tail -f /var/log/remote/*/auth.log`. Then log in to a target over SSH and watch the line appear.
2. **Generate a little noise by hand.** From your own computer, mistype the SSH login to a target four or five times, then run `sudo python3 /usr/local/bin/lab_detector.py /var/log/remote` on the collector. Your attempts may be below the thresholds, which is itself useful to learn from. Lower `--threshold` and see the difference. The target's firewall rate-limits repeated connections, so expect delays.
3. **See why central logs matter.** Do exercise 2 against both targets in quick succession and look for DET-003, which no single target could raise.
4. **Break the pipeline.** On a target run `sudo systemctl stop rsyslog`, make a login, restart it, and check that the queued message still arrives. Then stop `rsyslog` on the collector instead and repeat.
5. **Lock it down further.** Try to reach port 514 from your own computer. It should be refused, because only the targets are allowed. Explain why that matters.
6. **Tune it.** Find a threshold that stays quiet for normal typos but still catches a real burst. Write down the trade-off between missed attacks and noisy alerts.

## Design notes

- Syslog over plain TCP is **not encrypted**. That is acceptable on a private lab network and not acceptable across the internet. The extension below fixes it.
- Anyone who can reach port 514 can inject fake log lines. The firewall rule is the control, which is why it is per-source.
- The detector treats timestamps without a zone as UTC and needs `--year` for classic syslog lines, which carry no year. Lines in the ISO format that rsyslog can produce are exact.
- OpenSSH logs both an `Invalid user` line and a `Failed password` line for the same attempt. Only the second is counted, or every failure would be doubled.
- The targets deliberately run no fail2ban, so that bans do not hide the attack from the detector. A real setup would run both.
- The SSH firewall rule on the collector is `allow`, not `limit`, because the launcher makes several quick SSH calls that rate limiting would throttle.

## What was and was not tested

Tested here without any VMs: 38 unit tests covering both log formats, each rule and its near-misses, the sample logs, duplicate suppression, the cloud-init files (valid YAML, forwarding target, firewall posture, key-only SSH, and that the file the collector writes is the one cron scans), and input validation in the launcher. Changing the collector's folder name to the sender-supplied hostname makes two tests fail, as intended.

Not tested: starting the VMs, rsyslog actually forwarding, and cron running. This environment has no Multipass. The marker check at the end of `launch.py` exists so that the first real run tells you immediately whether logs are flowing. If it says `FAIL`, check `sudo rsyslogd -N1` on both machines and `sudo ufw status` on the collector, and note what you find.

## Skills shown

Centralised logging (rsyslog forwarding, queues, receivers), network segmentation by firewall rule, detection engineering with cross-host correlation, alert deduplication, secure handling of untrusted log fields, verifying a pipeline end to end.

## Extensions

- Encrypt the log channel with rsyslog TLS (`gtls` driver and a private CA).
- Add `auditd` and `fail2ban` events from Lab 1 to the same collector.
- Build a small Django dashboard that reads `lab-alerts.jsonl`.
- Send alerts to Slack or email.
- Replace the detector with a Wazuh or Elastic stack and compare the effort and the results.
