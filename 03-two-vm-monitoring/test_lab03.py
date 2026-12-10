import json
import tempfile
import unittest
from datetime import datetime, timedelta
from pathlib import Path

import yaml

import detector as det
import launch

HERE = Path(__file__).parent
SAMPLES = HERE / "samples"
KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample+Key/0123456789abcdefghijklmnopqrstuv me@laptop"
BASE = datetime(2026, 12, 10, 6, 0, 0)


def ev(seconds, ip="203.0.113.50", host="h1", user="root", kind="failed"):
    return {"kind": kind, "time": BASE + timedelta(seconds=seconds), "host": host, "user": user, "ip": ip}


def rules(alerts):
    return sorted(a["rule"] for a in alerts)


class ParserTests(unittest.TestCase):
    def test_iso_timestamp_is_converted_to_utc(self):
        line = "2026-12-10T07:12:01.120113+01:00 target01 sshd[1]: Failed password for root from 203.0.113.50 port 1 ssh2"
        event = det.parse_line(line, 2026)
        self.assertEqual(event["time"], datetime(2026, 12, 10, 6, 12, 1, 120113))
        self.assertEqual((event["host"], event["user"], event["ip"], event["kind"]), ("target01", "root", "203.0.113.50", "failed"))

    def test_classic_syslog_format_uses_given_year(self):
        line = "Dec  9 02:14:07 web01 sshd[2215]: Failed password for invalid user admin from 203.0.113.45 port 51141 ssh2"
        event = det.parse_line(line, 2026)
        self.assertEqual(event["time"], datetime(2026, 12, 9, 2, 14, 7))
        self.assertEqual(event["user"], "admin")

    def test_accepted_login(self):
        line = "2026-12-10T06:12:31+00:00 t sshd[1]: Accepted publickey for ops from 198.51.100.7 port 4 ssh2"
        self.assertEqual(det.parse_line(line, 2026)["kind"], "accepted")

    def test_ipv6_source(self):
        line = "2026-12-10T06:12:31+00:00 t sshd[1]: Failed password for root from 2001:db8::1 port 4 ssh2"
        self.assertEqual(det.parse_line(line, 2026)["ip"], "2001:db8::1")

    def test_invalid_user_line_is_not_double_counted(self):
        line = "2026-12-10T06:12:04+00:00 t sshd[1]: Invalid user admin from 203.0.113.50 port 51130"
        self.assertIsNone(det.parse_line(line, 2026))

    def test_unrelated_and_garbled_lines_are_ignored(self):
        for line in ("2026-12-10T07:55:00+00:00 t CRON[1]: session opened", "", "garbage", "2026-99-99T00:00:00 t sshd[1]: Failed password for a from 1.2.3.4"):
            self.assertIsNone(det.parse_line(line, 2026), line)


class DetectionTests(unittest.TestCase):
    def test_burst_on_one_host(self):
        alerts = det.analyse([ev(i * 10, user="root") for i in range(5)])
        self.assertEqual(rules(alerts), ["DET-001"])

    def test_below_threshold_is_quiet(self):
        self.assertEqual(det.analyse([ev(i * 10) for i in range(4)]), [])

    def test_slow_attempts_outside_the_window_are_quiet(self):
        self.assertEqual(det.analyse([ev(i * 300) for i in range(5)], window_minutes=10), [])

    def test_username_spraying(self):
        events = [ev(i * 20, user=u) for i, u in enumerate(["root", "admin", "oracle", "test"])]
        self.assertEqual(rules(det.analyse(events)), ["DET-002"])

    def test_same_address_on_several_hosts(self):
        events = [ev(i * 5, host="h1") for i in range(3)] + [ev(60 + i * 5, host="h2") for i in range(3)]
        alerts = det.analyse(events)
        self.assertEqual(rules(alerts), ["DET-003"])
        self.assertEqual(alerts[0]["hosts"], ["h1", "h2"])

    def test_one_host_alone_never_triggers_the_multihost_rule(self):
        self.assertNotIn("DET-003", rules(det.analyse([ev(i) for i in range(10)])))

    def test_success_after_burst_is_critical(self):
        events = [ev(i * 10) for i in range(5)] + [ev(60, kind="accepted", user="root")]
        alerts = det.analyse(events)
        self.assertIn("DET-004", rules(alerts))
        self.assertEqual(alerts[0]["severity"], "critical")

    def test_success_on_a_different_host_is_not_compromise(self):
        events = [ev(i * 10) for i in range(5)] + [ev(60, kind="accepted", host="other")]
        self.assertNotIn("DET-004", rules(det.analyse(events)))

    def test_normal_user_typo_then_success_is_quiet(self):
        events = [ev(0, ip="198.51.100.7", user="ops"), ev(15, ip="198.51.100.7", user="ops", kind="accepted")]
        self.assertEqual(det.analyse(events), [])

    def test_different_addresses_are_not_combined(self):
        events = [ev(i * 5, ip=f"203.0.113.{i}") for i in range(10)]
        self.assertEqual(det.analyse(events), [])

    def test_unsorted_input_is_handled(self):
        events = [ev(i * 10) for i in range(5)][::-1]
        self.assertEqual(rules(det.analyse(events)), ["DET-001"])


class SampleDataTests(unittest.TestCase):
    def setUp(self):
        self.events = det.load_events([str(SAMPLES)], 2026)
        self.alerts = det.analyse(self.events)

    def test_both_hosts_are_read(self):
        self.assertEqual({e["host"] for e in self.events}, {"target01", "target02"})

    def test_expected_alerts_for_the_attacker_only(self):
        self.assertEqual(rules(self.alerts), ["DET-001", "DET-002", "DET-003", "DET-004"])
        self.assertEqual({a["ip"] for a in self.alerts}, {"203.0.113.50"})

    def test_benign_activity_raises_nothing(self):
        flagged = {a["ip"] for a in self.alerts}
        self.assertNotIn("198.51.100.7", flagged)
        self.assertNotIn("192.0.2.99", flagged)

    def test_critical_alert_is_listed_first(self):
        self.assertEqual(self.alerts[0]["rule"], "DET-004")

    def test_cron_mode_never_repeats_an_alert(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp, "alerts.jsonl")
            self.assertEqual(det.main([str(SAMPLES), "--year", "2026", "--alerts-file", str(out)]), 1)
            first = out.read_text().splitlines()
            self.assertEqual(len(first), 4)
            self.assertEqual(det.main([str(SAMPLES), "--year", "2026", "--alerts-file", str(out)]), 0)
            self.assertEqual(out.read_text().splitlines(), first)

    def test_missing_path_exits_2(self):
        self.assertEqual(det.main(["/definitely/not/here"]), 2)


class CloudInitTests(unittest.TestCase):
    def render(self, name, ip=None):
        return yaml.safe_load(launch.render((HERE / name).read_text(), KEY, ip))

    def files(self, config):
        return {f["path"]: f["content"] for f in config["write_files"]}

    def test_both_templates_render_valid_yaml(self):
        collector = self.render("collector-cloud-init.yaml")
        target = self.render("target-cloud-init.yaml", "192.168.64.10")
        for config in (collector, target):
            self.assertEqual(config["users"][0]["ssh_authorized_keys"], [KEY])
            self.assertTrue(config["users"][0]["lock_passwd"])

    def test_target_forwards_auth_logs_to_the_collector_ip(self):
        conf = self.files(self.render("target-cloud-init.yaml", "192.168.64.10"))["/etc/rsyslog.d/90-forward-auth.conf"]
        self.assertIn('target="192.168.64.10"', conf)
        self.assertIn("auth,authpriv.*", conf)
        self.assertIn('queue.type="LinkedList"', conf)  # disk-assisted retry queue
        self.assertIn('action.resumeRetryCount="-1"', conf)

    def test_collector_path_uses_the_connection_address_not_the_sender_hostname(self):
        conf = self.files(self.render("collector-cloud-init.yaml"))["/etc/rsyslog.d/10-receive.conf"]
        self.assertIn("/var/log/remote/%fromhost-ip%/auth.log", conf)
        self.assertNotIn("%HOSTNAME%", conf)
        self.assertIn('input(type="imtcp" port="514")', conf)

    def test_collector_firewall_is_default_deny_and_does_not_open_514_globally(self):
        config = self.render("collector-cloud-init.yaml")
        self.assertIn("ufw default deny incoming", config["runcmd"])
        self.assertNotIn("514", " ".join(config["runcmd"]))

    def test_cron_job_scans_the_directory_the_collector_writes_to(self):
        files = self.files(self.render("collector-cloud-init.yaml"))
        cron = files["/etc/cron.d/lab-detector"]
        self.assertIn("/var/log/remote", cron)
        self.assertIn("/usr/local/bin/lab_detector.py", cron)
        self.assertIn("/var/log/remote/%fromhost-ip%/auth.log", files["/etc/rsyslog.d/10-receive.conf"])

    def test_ssh_is_key_only_everywhere_and_ubuntu_stays_allowed(self):
        for name, ip in (("collector-cloud-init.yaml", None), ("target-cloud-init.yaml", "192.168.64.10")):
            conf = self.files(self.render(name, ip))["/etc/ssh/sshd_config.d/99-hardening.conf"]
            for line in ("PasswordAuthentication no", "PermitRootLogin no", "AllowUsers ops ubuntu"):
                self.assertIn(line, conf)

    def test_sshd_is_validated_before_restart(self):
        for name, ip in (("collector-cloud-init.yaml", None), ("target-cloud-init.yaml", "192.168.64.10")):
            run = self.render(name, ip)["runcmd"]
            self.assertLess(run.index("sshd -t"), run.index("systemctl restart ssh"))


class LauncherTests(unittest.TestCase):
    def test_collector_ip_must_be_a_plain_ipv4_address(self):
        template = (HERE / "target-cloud-init.yaml").read_text()
        for bad in ("", "not-an-ip", '1.2.3.4" port="1', "1.2.3.4\nevil: true", "2001:db8::1", "999.1.1.1"):
            with self.assertRaises(ValueError, msg=bad):
                launch.render(template, KEY, bad)

    def test_target_template_requires_the_collector_ip(self):
        with self.assertRaises(ValueError):
            launch.render((HERE / "target-cloud-init.yaml").read_text(), KEY)

    def test_bad_keys_are_rejected(self):
        for bad in ("", "hello", KEY + "\nssh-rsa AAAA"):
            with self.assertRaises(ValueError):
                launch.render("- __SSH_PUBLIC_KEY__", bad)

    def test_vm_names_and_limits(self):
        self.assertEqual(launch.vm_names("lab3-", 2), ("lab3-collector", ["lab3-target01", "lab3-target02"]))
        for bad in (0, 4):
            with self.assertRaises(ValueError):
                launch.vm_names("lab3-", bad)

    def test_firewall_rule_is_scoped_to_one_source_and_port(self):
        self.assertEqual(launch.firewall_command("192.168.64.11"),
                         ["sudo", "ufw", "allow", "from", "192.168.64.11", "to", "any", "port", "514", "proto", "tcp"])
        with self.assertRaises(ValueError):
            launch.firewall_command("0.0.0.0/0")

    def test_marker_script_is_a_single_safe_loop(self):
        marker = launch.new_marker()
        script = launch.wait_for_marker_script(marker)
        self.assertIn(marker, script)
        self.assertTrue(script.startswith("for i in $(seq 15)"))
        with self.assertRaises(ValueError):
            launch.wait_for_marker_script("x; rm -rf /")

    def test_markers_are_unique(self):
        self.assertNotEqual(launch.new_marker(), launch.new_marker())

    def test_vm_ip_parsing(self):
        info = json.dumps({"info": {"vm": {"ipv4": ["10.1.2.3", "172.17.0.1"]}}})
        self.assertEqual(launch.vm_ip(info, "vm"), "10.1.2.3")
        self.assertIsNone(launch.vm_ip(json.dumps({"info": {"vm": {"ipv4": []}}}), "vm"))


if __name__ == "__main__":
    unittest.main()
