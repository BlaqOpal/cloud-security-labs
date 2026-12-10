import json

from django.conf import settings
from django.core.exceptions import RequestDataTooBig
from django.http import JsonResponse
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_GET, require_POST


@require_GET
def index(request):
    return JsonResponse({"service": "lab-api", "status": "ok"})


@require_GET
def health(request):
    return JsonResponse({"status": "healthy"})


@require_GET
def info(request):
    """Safe diagnostics: never include settings values, keys or environment."""
    client_ip = request.headers.get("X-Real-IP", request.META.get("REMOTE_ADDR"))
    return JsonResponse({"debug": settings.DEBUG, "client_ip": client_ip})


# Exempt from CSRF on purpose: this is a stateless JSON API with no cookies or
# sessions, so there is no ambient browser credential for an attacker to ride.
@csrf_exempt
@require_POST
def echo(request):
    try:
        payload = json.loads(request.body)
    except RequestDataTooBig:
        return JsonResponse({"error": "payload too large"}, status=413)
    except (ValueError, UnicodeDecodeError):
        payload = None
    if not isinstance(payload, dict):
        return JsonResponse({"error": "send a JSON object"}, status=400)
    return JsonResponse({"received_keys": sorted(payload)[:20]})
