import json
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).parent
sys.path.insert(0, str(HERE / "app"))

import audit_compose as ac
import setup as lab_setup
import smoke_test as st

import os
import secrets as _secrets

SECRET_VALUE = _secrets.token_urlsafe(48)
_secret_file = tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False)
_secret_file.write(SECRET_VALUE)
_secret_file.close()
os.environ["APP_SECRET_FILE"] = _secret_file.name
os.environ["DJANGO_SETTINGS_MODULE"] = "labapi.settings"

try:
    import django

    django.setup()
    from django.core.exceptions import ImproperlyConfigured
    from django.core.management import call_command
    from django.test import Client
    from labapi import settings as lab_settings
except ImportError:  # Django is only needed for the app tests
    django = None

NGINX = (HERE / "nginx" / "default.conf").read_text()
DOCKERFILE = (HERE / "app" / "Dockerfile").read_text()


def good_service(**overrides):
    svc = {"image": "nginx:1.27", "user": "101:101", "read_only": True, "cap_drop": ["ALL"],
           "security_opt": ["no-new-privileges:true"], "mem_limit": "134217728", "pids_limit": 100,
           "healthcheck": {"test": ["CMD", "true"]}, "networks": {"backend": None}}
    svc.update(overrides)
    return svc


def rules(findings):
    return {f["rule"] for f in findings}


class ComposeAuditTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which("docker"), "docker CLI not installed")
    def test_project_compose_file_is_clean(self):
        config = ac.load_config(str(HERE / "compose.yaml"))
        self.assertEqual(ac.audit(config, {"proxy"}), [])

    def test_good_service_has_no_findings(self):
        cfg = {"services": {"api": good_service()}, "networks": {"backend": {"internal": True}}}
        self.assertEqual(ac.audit(cfg, set()), [])

    def test_bad_service_is_flagged_everywhere(self):
        bad = {"image": "app", "privileged": True, "network_mode": "host", "pid": "host", "cap_add": ["SYS_ADMIN"],
               "volumes": [{"type": "bind", "source": "/var/run/docker.sock", "target": "/s"},
                           {"type": "bind", "source": "/etc", "target": "/host"},
                           {"type": "bind", "source": "/data", "target": "/d"}],
               "ports": [{"published": "5432", "target": 5432}],
               "environment": {"DB_PASSWORD": "hunter2", "MODE": "prod"}}
        found = rules(ac.audit_service("db", bad, {"proxy"}))
        for rule in ("DC-001", "DC-002", "DC-003", "DC-004", "DC-005", "DC-006", "DC-007", "DC-008", "DC-009",
                     "DC-010", "DC-011", "DC-012", "DC-013", "DC-014", "DC-015", "DC-016", "DC-017"):
            self.assertIn(rule, found)

    def test_public_service_may_publish_ports(self):
        svc = good_service(ports=[{"published": "443", "target": 8443}])
        self.assertNotIn("DC-016", rules(ac.audit_service("proxy", svc, {"proxy"})))

    def test_pinned_digest_and_tags_are_accepted(self):
        for image in ("nginx:1.27", "nginx@sha256:" + "a" * 64, "registry:5000/app:2.1"):
            self.assertNotIn("DC-012", rules(ac.audit_service("s", good_service(image=image), set())), image)
        for image in ("nginx", "nginx:latest", "registry:5000/app"):
            self.assertIn("DC-012", rules(ac.audit_service("s", good_service(image=image), set())), image)

    def test_root_user_variants(self):
        for user in ("root", "0", "0:0", ""):
            self.assertIn("DC-007", rules(ac.audit_service("s", good_service(user=user), set())), user)

    def test_environment_list_form_and_empty_values(self):
        svc = good_service(environment=["API_TOKEN=abc", "PASSWORD_FILE", "DEBUG=1"])
        self.assertEqual([f["message"] for f in ac.audit_service("s", svc, set()) if f["rule"] == "DC-017"],
                         ["Secret-looking variable 'API_TOKEN' is set in the Compose file."])

    def test_backend_on_external_network_is_noted(self):
        cfg = {"services": {"api": good_service(networks={"frontend": None})}, "networks": {"frontend": {}}}
        self.assertIn("DC-018", rules(ac.audit(cfg, set())))

    def test_exit_codes(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp, "bad.json")
            bad.write_text(json.dumps({"services": {"x": {"image": "x", "privileged": True}}}))
            self.assertEqual(ac.main(["--from-json", str(bad)]), 1)
            ok = Path(tmp, "ok.json")
            ok.write_text(json.dumps({"services": {"x": good_service()}, "networks": {"backend": {"internal": True}}}))
            self.assertEqual(ac.main(["--from-json", str(ok)]), 0)
            self.assertEqual(ac.main(["--from-json", str(Path(tmp, "missing.json"))]), 2)


class ConfigFileTests(unittest.TestCase):
    def test_nginx_sets_every_header_the_smoke_test_expects(self):
        for header, wanted in st.REQUIRED_HEADERS.items():
            self.assertRegex(NGINX, rf'(?i)add_header {header} "[^"]*{re.escape(wanted or "")}[^"]*" always', header)

    def test_nginx_hides_upstream_copies_of_headers_it_sets(self):
        for name in ("X-Content-Type-Options", "X-Frame-Options", "Referrer-Policy", "Strict-Transport-Security"):
            self.assertIn(f"proxy_hide_header {name};", NGINX)

    def test_host_header_matches_django_allowed_hosts(self):
        self.assertIn("proxy_set_header Host app;", NGINX)
        self.assertIn('"app,localhost,127.0.0.1"', (HERE / "app" / "labapi" / "settings.py").read_text())

    def test_nginx_hides_version_limits_rate_and_size(self):
        for text in ("server_tokens off;", "limit_req_zone", "limit_req zone=perip", "client_max_body_size 16k;",
                     "limit_req_status 429;", "proxy_hide_header Server;"):
            self.assertIn(text, NGINX)

    def test_tls_only_modern_protocols(self):
        self.assertIn("ssl_protocols       TLSv1.2 TLSv1.3;", NGINX)
        self.assertNotRegex(NGINX, r"TLSv1(\.0|\.1)?[ ;]")

    def test_nginx_ports_match_compose(self):
        compose = (HERE / "compose.yaml").read_text()
        for port in ("8080", "8443"):
            self.assertIn(f"listen {port}", NGINX)
            self.assertIn(f":{port}", compose)

    def test_dockerfile_is_multistage_pinned_and_non_root(self):
        self.assertEqual(len(re.findall(r"^FROM ", DOCKERFILE, re.M)), 2)
        self.assertNotIn(":latest", DOCKERFILE)
        self.assertRegex(DOCKERFILE, r"(?m)^USER 10001:10001$")
        self.assertIn("labapi.wsgi:application", DOCKERFILE)
        self.assertIn("--no-cache-dir", DOCKERFILE)

    def test_pinned_requirements(self):
        for line in (HERE / "app" / "requirements.txt").read_text().split():
            self.assertRegex(line, r"^[\w.-]+==\d+(\.\d+)+$")

    def test_secrets_and_certs_are_gitignored(self):
        ignored = (HERE / ".gitignore").read_text().split()
        self.assertIn("certs/", ignored)
        self.assertIn("secrets/", ignored)


class SmokeHelperTests(unittest.TestCase):
    GOOD = {"Strict-Transport-Security": "max-age=300", "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY",
            "Referrer-Policy": "no-referrer", "Content-Security-Policy": "default-src 'none'", "Server": "nginx"}

    def test_good_headers_pass(self):
        self.assertTrue(all(ok for _, ok, _ in st.check_security_headers(self.GOOD)))

    def test_missing_and_wrong_headers_fail(self):
        headers = {k: v for k, v in self.GOOD.items() if k != "Content-Security-Policy"}
        headers["X-Frame-Options"] = "SAMEORIGIN"
        failed = {name for name, ok, _ in st.check_security_headers(headers) if not ok}
        self.assertEqual(failed, {"header content-security-policy", "header x-frame-options"})

    def test_version_leaks_detected(self):
        self.assertTrue(st.check_no_version_leak({"Server": "nginx"})[1])
        self.assertFalse(st.check_no_version_leak({"Server": "nginx/1.27.0"})[1])
        self.assertFalse(st.check_no_version_leak({"Server": "gunicorn"})[1])
        self.assertFalse(st.check_no_version_leak({"X-Powered-By": "PHP/8.2"})[1])

    def test_unreachable_stack_exits_2(self):
        self.assertEqual(st.main(["--host", "127.0.0.1", "--http-port", "1", "--https-port", "1"]), 2)


class SetupTests(unittest.TestCase):
    def test_secret_is_random_and_long(self):
        self.assertNotEqual(lab_setup.new_secret(), lab_setup.new_secret())
        self.assertGreaterEqual(len(lab_setup.new_secret()), 50)  # Django warns below 50 characters

    def test_san_list(self):
        self.assertEqual(lab_setup.san_list(["localhost"], ["127.0.0.1", "10.0.0.5"]),
                         "DNS:localhost,IP:127.0.0.1,IP:10.0.0.5")

    @unittest.skipUnless(shutil.which("openssl"), "openssl not installed")
    def test_generated_certificate_contains_the_vm_address(self):
        with tempfile.TemporaryDirectory() as tmp:
            cert, key = Path(tmp, "c.pem"), Path(tmp, "k.pem")
            san = lab_setup.san_list(["localhost"], ["127.0.0.1", "192.168.64.5"])
            subprocess.run(lab_setup.openssl_command(cert, key, san), check=True, capture_output=True)
            text = subprocess.run(["openssl", "x509", "-in", str(cert), "-noout", "-text"],
                                  capture_output=True, text=True, check=True).stdout
            self.assertIn("IP Address:192.168.64.5", text)
            self.assertIn("DNS:localhost", text)


@unittest.skipIf(django is None, "Django not installed (pip install Django)")
class AppTests(unittest.TestCase):
    def setUp(self):
        self.client = Client(SERVER_NAME="app")

    def test_health_and_index(self):
        self.assertEqual(self.client.get("/health").json(), {"status": "healthy"})
        self.assertEqual(self.client.get("/").json(), {"service": "lab-api", "status": "ok"})

    def test_only_expected_methods_are_allowed(self):
        self.assertEqual(self.client.post("/health").status_code, 405)
        self.assertEqual(self.client.get("/echo").status_code, 405)

    def test_info_reports_client_ip_and_never_the_secret(self):
        response = self.client.get("/info", HTTP_X_REAL_IP="203.0.113.9")
        self.assertEqual(response.json(), {"debug": False, "client_ip": "203.0.113.9"})
        self.assertNotIn(SECRET_VALUE.encode(), response.content)

    def test_echo_validates_input(self):
        ok = self.client.post("/echo", {"b": 1, "a": 2}, content_type="application/json")
        self.assertEqual(ok.json(), {"received_keys": ["a", "b"]})
        self.assertEqual(self.client.post("/echo", "not json", content_type="application/json").status_code, 400)
        self.assertEqual(self.client.post("/echo", "[1, 2]", content_type="application/json").status_code, 400)

    def test_oversized_body_is_rejected(self):
        response = self.client.post("/echo", b"x" * 20_000, content_type="application/json")
        self.assertEqual(response.status_code, 413)

    def test_unknown_host_header_is_rejected(self):
        self.assertEqual(Client(SERVER_NAME="evil.example").get("/health").status_code, 400)

    def test_404_does_not_leak_debug_details(self):
        response = self.client.get("/no-such-page")
        self.assertEqual(response.status_code, 404)
        for word in (b"URLconf", b"Traceback"):
            self.assertNotIn(word, response.content)

    def test_django_deploy_check_is_clean(self):
        call_command("check", deploy=True, fail_level="WARNING")

    def test_settings_are_production_safe(self):
        self.assertFalse(lab_settings.DEBUG)
        self.assertEqual(lab_settings.SECRET_KEY, SECRET_VALUE)
        self.assertNotIn("*", lab_settings.ALLOWED_HOSTS)
        # Django replaces an empty DATABASES with a dummy backend that cannot run queries.
        self.assertEqual({db["ENGINE"] for db in lab_settings.DATABASES.values()}, {"django.db.backends.dummy"})
        self.assertEqual(lab_settings.INSTALLED_APPS, [])

    def test_missing_or_empty_secret_stops_startup(self):
        with self.assertRaises(ImproperlyConfigured):
            lab_settings.read_secret("/nonexistent/secret")
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as empty:
            pass
        with self.assertRaises(ImproperlyConfigured):
            lab_settings.read_secret(empty.name)


if __name__ == "__main__":
    unittest.main()
