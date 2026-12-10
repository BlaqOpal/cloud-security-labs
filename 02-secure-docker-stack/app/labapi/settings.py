"""Production-style settings for a small, stateless JSON API.

Everything sensitive comes from outside the image: the SECRET_KEY is read from a
Docker secret file, and nothing is hard-coded or read from a default.
"""
import os
from pathlib import Path

from django.core.exceptions import ImproperlyConfigured

BASE_DIR = Path(__file__).resolve().parent.parent


def read_secret(path):
    try:
        value = Path(path).read_text(encoding="utf-8").strip()
    except OSError as error:
        raise ImproperlyConfigured(f"Cannot read the secret file {path}: {error.strerror}") from error
    if not value:
        raise ImproperlyConfigured(f"The secret file {path} is empty.")
    return value


SECRET_KEY = read_secret(os.environ.get("APP_SECRET_FILE", "/run/secrets/app_secret"))
DEBUG = False

# nginx forwards requests with Host: app, so these are the only names Django accepts.
ALLOWED_HOSTS = [h for h in os.environ.get("DJANGO_ALLOWED_HOSTS", "app,localhost,127.0.0.1").split(",") if h]

INSTALLED_APPS = []  # no admin, auth, sessions or messages: nothing this API does not use
MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "django.middleware.common.CommonMiddleware",  # this is what validates the Host header against ALLOWED_HOSTS
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
]
ROOT_URLCONF = "labapi.urls"
WSGI_APPLICATION = "labapi.wsgi.application"
DATABASES = {}  # stateless: no database means no SQL injection surface and a read-only container
USE_TZ = True
APPEND_SLASH = False  # an API: unknown paths are 404s, never redirects

# Behind the nginx proxy, which terminates TLS and sets X-Forwarded-Proto.
SECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https")
SECURE_REFERRER_POLICY = "no-referrer"
SECURE_HSTS_SECONDS = 300  # short on purpose: the lab uses a self-signed certificate
SECURE_HSTS_INCLUDE_SUBDOMAINS = True
X_FRAME_OPTIONS = "DENY"
SESSION_COOKIE_SECURE = True
CSRF_COOKIE_SECURE = True
DATA_UPLOAD_MAX_MEMORY_SIZE = 16 * 1024

SILENCED_SYSTEM_CHECKS = [
    "security.W008",  # HTTP to HTTPS redirect is done by nginx, not Django
    "security.W021",  # HSTS preload needs a 1-year max-age; not appropriate for a lab certificate
]
