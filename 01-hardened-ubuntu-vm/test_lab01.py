import json
import unittest
from pathlib import Path

import yaml

import launch
import verify_hardening as vh

HERE = Path(__file__).parent
KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample+Key/0123456789abcdefghijklmnopqrstuv me@laptop"

GOOD = {
    ("sshd", "-T"): "permitrootlogin no\npasswordauthentication no\nkbdinteractiveauthentication no\n"
                    "pubkeyauthentication yes\nx11forwarding no\nmaxauthtries 3\nport 22",
    ("ufw", "status", "verbose"): "Status: active\nLogging: on (low)\nDefault: deny (incoming), allow (outgoing), disabled (routed)\n"
                                   "\nTo                         Action      From\n--                         ------      ----\n"
                                   "22/tcp                     LIMIT IN    Anywhere\n22/tcp (v6)                LIMIT IN    Anywhere (v6)",
    ("systemctl", "is-active", "fail2ban"): "active",
    ("systemctl", "is-active", "auditd"): "active",
    ("fail2ban-client", "status", "sshd"): "Status for the jail: sshd\n|- Filter",
    ("auditctl", "-l"): "-w /etc/passwd -p wa -k identity",
    ("passwd", "-S", "root"): "root L 2026-12-09 0 99999 7 -1",
    ("ss", "-tlnH"): "LISTEN 0 4096 127.0.0.53%lo:53 0.0.0.0:*\nLISTEN 0 128 0.0.0.0:22 0.0.0.0:*\nLISTEN 0 128 [::]:22 [::]:*",
    **{("sysctl", "-n", k): v for k, v in vh.EXPECTED_SYSCTL.items()},
}
FILES = {"/etc/apt/apt.conf.d/20auto-upgrades": 'APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "1";\n'}


class FakeHost(vh.Host):
    def __init__(self, outputs=None, files=None):
        self.outputs = {**GOOD, **(outputs or {})}
        self.files = {**FILES, **(files or {})}

    def run(self, command):
        return self.outputs.get(tuple(command), "")

    def read(self, path):
        return self.files.get(path, "")


def failed(host):
    return {r.name for r in vh.run_checks(host) if not r.ok}


class VerifierTests(unittest.TestCase):
    def test_good_host_passes_everything(self):
        self.assertEqual(failed(FakeHost()), set())

    def test_password_auth_enabled(self):
        out = GOOD[("sshd", "-T")].replace("passwordauthentication no", "passwordauthentication yes")
        self.assertEqual(failed(FakeHost({("sshd", "-T"): out})), {"sshd passwordauthentication"})

    def test_too_many_auth_tries(self):
        out = GOOD[("sshd", "-T")].replace("maxauthtries 3", "maxauthtries 6")
        self.assertEqual(failed(FakeHost({("sshd", "-T"): out})), {"sshd maxauthtries"})

    def test_firewall_inactive(self):
        host = FakeHost({("ufw", "status", "verbose"): "Status: inactive"})
        self.assertEqual(failed(host), {"ufw active", "ufw default deny incoming", "ufw only allows SSH"})

    def test_extra_open_port_in_firewall(self):
        status = GOOD[("ufw", "status", "verbose")] + "\n8080/tcp                   ALLOW IN    Anywhere"
        self.assertEqual(failed(FakeHost({("ufw", "status", "verbose"): status})), {"ufw only allows SSH"})

    def test_fail2ban_down(self):
        host = FakeHost({("systemctl", "is-active", "fail2ban"): "inactive", ("fail2ban-client", "status", "sshd"): ""})
        self.assertEqual(failed(host), {"fail2ban running", "fail2ban sshd jail enabled"})

    def test_unattended_upgrades_off(self):
        host = FakeHost(files={"/etc/apt/apt.conf.d/20auto-upgrades": 'APT::Periodic::Unattended-Upgrade "0";'})
        self.assertEqual(failed(host), {"unattended upgrades enabled"})

    def test_sysctl_drift(self):
        host = FakeHost({("sysctl", "-n", "net.ipv4.tcp_syncookies"): "0"})
        self.assertEqual(failed(host), {"sysctl net.ipv4.tcp_syncookies"})

    def test_root_not_locked(self):
        host = FakeHost({("passwd", "-S", "root"): "root P 2026-12-09 0 99999 7 -1"})
        self.assertEqual(failed(host), {"root password locked"})

    def test_unexpected_listener(self):
        ss = GOOD[("ss", "-tlnH")] + "\nLISTEN 0 511 0.0.0.0:80 0.0.0.0:*"
        self.assertEqual(failed(FakeHost({("ss", "-tlnH"): ss})), {"only SSH listens publicly"})

    def test_loopback_listeners_are_ignored(self):
        self.assertEqual(vh.public_ports("LISTEN 0 4096 127.0.0.1:5432 0.0.0.0:*\nLISTEN 0 1 [::1]:631 [::]:*"), set())

    def test_empty_host_fails_instead_of_crashing(self):
        self.assertTrue(failed(FakeHost({k: "" for k in GOOD}, {k: "" for k in FILES})))


class CloudInitTests(unittest.TestCase):
    def setUp(self):
        self.text = (HERE / "cloud-init.yaml").read_text()
        self.config = yaml.safe_load(launch.render(self.text, KEY))

    def test_renders_valid_yaml_with_the_key(self):
        self.assertEqual(self.config["users"][0]["ssh_authorized_keys"], [KEY])
        self.assertTrue(self.text.startswith("#cloud-config"))

    def test_template_still_has_placeholder(self):
        self.assertIn(launch.PLACEHOLDER, self.text)

    def test_user_is_key_only(self):
        user = self.config["users"][0]
        self.assertTrue(user["lock_passwd"])

    def test_multipass_user_stays_allowed_over_ssh(self):
        files = {f["path"]: f["content"] for f in self.config["write_files"]}
        self.assertIn("AllowUsers ops ubuntu", files["/etc/ssh/sshd_config.d/99-hardening.conf"])

    def test_every_verified_sshd_setting_is_in_the_config(self):
        files = {f["path"]: f["content"] for f in self.config["write_files"]}
        lines = {line.strip().lower() for line in files["/etc/ssh/sshd_config.d/99-hardening.conf"].splitlines()}
        for key, wanted in vh.EXPECTED_SSHD.items():
            self.assertIn(f"{key} {wanted}", lines)
        self.assertIn(f"maxauthtries {vh.MAX_AUTH_TRIES}", lines)

    def test_every_verified_sysctl_value_is_configured(self):
        conf = {f["path"]: f["content"] for f in self.config["write_files"]}["/etc/sysctl.d/99-hardening.conf"]
        for key, wanted in vh.EXPECTED_SYSCTL.items():
            self.assertIn(f"{key} = {wanted}", conf)

    def test_firewall_commands_come_before_enable(self):
        run = self.config["runcmd"]
        self.assertLess(run.index("ufw limit 22/tcp"), run.index("ufw --force enable"))

    def test_sshd_is_validated_before_restart(self):
        run = self.config["runcmd"]
        self.assertLess(run.index("sshd -t"), run.index("systemctl restart ssh"))


class LauncherTests(unittest.TestCase):
    def test_rejects_garbage_keys(self):
        for bad in ("", "hello world", KEY + "\nssh-rsa AAAA", "ssh-ed25519"):
            with self.assertRaises(ValueError):
                launch.render("- __SSH_PUBLIC_KEY__", bad)

    def test_key_comment_with_special_characters_stays_valid_yaml(self):
        key = "ssh-ed25519 AAAAC3Nza me@laptop: it's & \"quoted\""
        self.assertEqual(yaml.safe_load(launch.render("- __SSH_PUBLIC_KEY__", key)), [key])

    def test_launch_command(self):
        cmd = launch.launch_command("vm", 2, "2G", "10G", Path("x.yaml"))
        self.assertEqual(cmd[:5], ["multipass", "launch", "24.04", "--name", "vm"])
        self.assertIn("--cloud-init", cmd)

    def test_vm_ip_parsing(self):
        info = json.dumps({"info": {"vm": {"ipv4": ["10.1.2.3"]}}})
        self.assertEqual(launch.vm_ip(info, "vm"), "10.1.2.3")
        self.assertIsNone(launch.vm_ip(json.dumps({"info": {}}), "vm"))


if __name__ == "__main__":
    unittest.main()
