# Lab 2: Secure Containerised Web Stack with Docker

Run a small API behind a hardened reverse proxy, then audit the configuration before deploy and attack-test it after. The goal is to practise container security as engineering, not as a checklist.

```
internet ──► proxy (nginx, :80/:443) ──► app (Django + gunicorn, :8000)
             frontend + backend networks    backend network only (internal: no route out)
```

## Controls

| Layer | Control | Where |
|-------|---------|-------|
| Image | Multi-stage build, no build tools in the final image, pinned dependencies, no pip cache | `app/Dockerfile` |
| Identity | Runs as UID 10001 (app) and 101 (nginx), never root | `Dockerfile`, `compose.yaml` |
| Filesystem | Read-only root, writable `tmpfs` only for `/tmp` | `compose.yaml` |
| Kernel | `cap_drop: ALL`, `no-new-privileges`, no privileged mode | `compose.yaml` |
| Resources | Memory, CPU and process limits per container | `compose.yaml` |
| Network | App is on an `internal` network; only the proxy publishes ports | `compose.yaml` |
| Secrets | Delivered as a Docker secret file and used as Django's `SECRET_KEY`; never in env vars or the image; no endpoint returns it | `compose.yaml`, `app/labapi/settings.py` |
| Django | `DEBUG=False`, strict `ALLOWED_HOSTS`, no database, no admin or sessions, HSTS and secure cookies, passes `check --deploy` | `app/labapi/settings.py` |
| Transport | TLS 1.2+ only, HTTP redirects to HTTPS | `nginx/default.conf` |
| Edge | Security headers, version hiding, 10 req/s rate limit, 16 KB body cap | `nginx/default.conf` |
| Health | Health checks; the proxy waits for a healthy app | `compose.yaml` |

## Run it

On a machine with Docker (or inside a Multipass VM, see below):

```bash
python setup.py                    # creates a self-signed certificate and the app secret
docker compose up -d --build
python smoke_test.py               # 14 black-box checks against the running stack
```

Before deploying anything, audit the configuration without starting it:

```bash
python audit_compose.py            # exit 0 when no high or critical findings
python -m unittest -v              # 35 tests, no containers needed (needs: pip install Django)
```

### Run it inside a Multipass VM

```bash
multipass launch 24.04 --name dockerhost --cpus 2 --memory 2G --disk 15G
multipass transfer -r 02-secure-docker-stack dockerhost:/home/ubuntu/
multipass exec dockerhost -- sudo apt-get update
multipass exec dockerhost -- sudo apt-get install -y docker.io docker-compose-v2 python3 openssl
multipass info dockerhost                                  # note the IPv4 address
multipass exec dockerhost -- bash -c "cd 02-secure-docker-stack && python3 setup.py --ip <VM_IP> && sudo docker compose up -d --build"
python smoke_test.py --host <VM_IP>
```

## Try to break it

1. **Audit catches mistakes.** Add `privileged: true` to `app` in `compose.yaml` and run `python audit_compose.py`. It should report a critical finding and exit 1. Undo it.
2. **Read-only filesystem.** `docker exec secure-stack-app-1 touch /pwned` must fail. `docker exec secure-stack-app-1 id` must show uid 10001.
3. **No direct access to the app.** `curl http://localhost:8000` from the host must fail, while `docker compose exec proxy wget -qO- http://app:8000/health` works because the proxy shares the backend network.
4. **No way out.** `docker compose exec app python -c "import urllib.request as u; u.urlopen('http://example.com', timeout=3)"` must fail because the backend network is internal.
5. **Rate limiting.** `for i in $(seq 40); do curl -sk -o /dev/null -w "%{http_code} " https://localhost/; done` should end in `429`.
6. **Scan the image for known vulnerabilities.** With [Trivy](https://trivy.dev): `trivy image secure-stack-app:1.0`. Record the counts, then rebuild with `docker compose build --no-cache --pull` and compare. This is a good table for your write-up.
7. **Django's own deploy check.** `docker compose exec app python manage.py check --deploy` should print `no issues (2 silenced)`. Read the two silenced checks in `settings.py` and explain why each is safe to silence. Then set `DEBUG = True` locally, request a bad URL, and see what an attacker would learn.
8. **Wrong secret.** Delete `secrets/app_secret.txt`, run `docker compose up app`, and confirm Django refuses to start instead of falling back to a default key.
9. **Compare the image size** of this multi-stage build with a single-stage build of the same app.

## Django notes

- `settings.py` reads `SECRET_KEY` from the Docker secret file and raises `ImproperlyConfigured` if it is missing or empty, so the app can never start with a default or leaked key.
- `INSTALLED_APPS` is empty and `DATABASES` is `{}`. A stateless API does not need the admin, auth or sessions, and every unused component is attack surface you do not have to patch.
- nginx sends `Host: app`, and `ALLOWED_HOSTS` accepts only `app`, `localhost` and `127.0.0.1`. Set `DJANGO_ALLOWED_HOSTS` if you add other names.
- `/echo` is `@csrf_exempt` because it is a stateless JSON API with no cookies. If you add login or sessions, remove the exemption.
- `SECURE_HSTS_SECONDS = 300` and the `W021` silence are lab values. Use a long max-age with a real certificate in production.
- nginx hides Django's copies of the security headers so each is sent once.

## Design notes

- Compose is audited in its **resolved** form (`docker compose config --format json`), so YAML anchors and defaults cannot hide a setting.
- Hardening options live in one YAML anchor (`x-hardening`) so they cannot drift between services.
- `user:` is set in Compose as well as in the Dockerfile so the static audit can see it.
- Docker publishes ports by editing firewall rules directly, so published ports can bypass `ufw`. This is why exposure is controlled by what Compose publishes (only the proxy), not by the host firewall alone.

## What was and was not tested

Tested without a Docker daemon: the 35 unit tests (including Django's `check --deploy`), `docker compose config` accepts the file, the real Compose file audits with 0 findings, certificate generation with the right SAN, and two deliberate breakages (a removed header, a writable filesystem) were caught by the tests.

Not tested: building the images and running the containers. This environment had the Docker CLI but no daemon, so `nginx -t`, the image build, container start-up and `smoke_test.py` have not been run. Expect to fix small things on your first run; that is normal, and worth recording in your write-up.

## Limits

- The certificate is self-signed and the lab key is readable by the container user. Production needs a real certificate and a secret store.
- Images are pinned by tag, not digest. For production pin digests and rebuild on a schedule.
- No logging pipeline yet (see Lab 3 ideas).

## Skills shown

Django production hardening, Dockerfile and Compose hardening, container isolation (users, capabilities, read-only filesystems, networks), secrets handling, reverse proxy security (TLS, headers, rate limiting), policy-as-code auditing, black-box verification.

## Extensions

- Add a Trivy step and fail the audit on high CVEs.
- Add a WAF layer (ModSecurity with the OWASP Core Rule Set).
- Add Prometheus and Grafana on a third network.
- Run the audit in GitHub Actions on every pull request.
