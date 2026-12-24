"""Optional deployment authentication, role enforcement and safe request telemetry."""

import base64
import binascii
import hmac
import logging
import os
from collections import defaultdict
from threading import Lock
from time import perf_counter

from starlette.datastructures import Headers
from starlette.responses import JSONResponse

logger = logging.getLogger("uvicorn.error")
metrics_lock = Lock()
metrics = defaultdict(lambda: {"requests": 0, "errors": 0, "total_ms": 0.0, "max_ms": 0.0})


def credentials():
    if os.getenv("SENTINEL_AUTH_REQUIRED", "false").lower() != "true":
        return None
    analyst, viewer = os.getenv("SENTINEL_ANALYST_PASSWORD", ""), os.getenv("SENTINEL_VIEWER_PASSWORD", "")
    if len(analyst) < 16 or len(viewer) < 16 or analyst == viewer:
        raise RuntimeError("Set distinct analyst and viewer passwords of at least 16 characters.")
    return {"analyst": analyst, "viewer": viewer}


def authenticate(headers, configured):
    if configured is None:
        return "analyst"
    try:
        scheme, encoded = headers.get("authorization", "").split(" ", 1)
        if scheme.lower() != "basic":
            return None
        username, password = base64.b64decode(encoded, validate=True).decode("utf-8").split(":", 1)
    except (ValueError, UnicodeError, binascii.Error):
        return None
    expected = configured.get(username, "")
    if expected and hmac.compare_digest(password.encode(), expected.encode()):
        return username
    return None


def same_origin(scope, headers):
    origin = headers.get("origin")
    if not origin:
        return headers.get("sec-fetch-site") != "cross-site"
    scheme = "https" if scope["scheme"] in {"https", "wss"} else "http"
    return origin == f"{scheme}://{headers.get('host')}"


def request_metrics():
    with metrics_lock:
        return {key: {"requests": row["requests"], "errors": row["errors"],
                      "mean_ms": round(row["total_ms"] / row["requests"], 2),
                      "max_ms": round(row["max_ms"], 2)} for key, row in metrics.items()}


class ServiceMiddleware:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] not in {"http", "websocket"}:
            await self.app(scope, receive, send)
            return
        headers = Headers(scope=scope)
        configured = credentials()
        role = authenticate(headers, configured)
        scope.setdefault("state", {})["role"] = role
        if scope["type"] == "websocket":
            if role is None or (configured is not None and not same_origin(scope, headers)):
                await send({"type": "websocket.close", "code": 1008})
                return
            await self.app(scope, receive, send)
            return
        method, path = scope["method"], scope["path"]
        started, status = perf_counter(), 500

        async def observe(message):
            nonlocal status
            if message["type"] == "http.response.start":
                status = message["status"]
                if path.startswith("/api/") or configured is not None:
                    message.setdefault("headers", []).append((b"cache-control", b"no-store"))
                message.setdefault("headers", []).append((b"x-content-type-options", b"nosniff"))
            await send(message)

        try:
            public = path == "/api/health" or method == "OPTIONS"
            if role is None and not public:
                response = JSONResponse({"detail": "Authentication required"}, status_code=401,
                    headers={"WWW-Authenticate": 'Basic realm="SentinelAI", charset="UTF-8"'})
                await response(scope, receive, observe)
            elif not public and method not in {"GET", "HEAD"} and configured is not None and not same_origin(scope, headers):
                await JSONResponse({"detail": "Cross-origin writes are forbidden"}, status_code=403)(scope, receive, observe)
            elif not public and role == "viewer" and method not in {"GET", "HEAD"}:
                await JSONResponse({"detail": "Analyst access required"}, status_code=403)(scope, receive, observe)
            else:
                await self.app(scope, receive, observe)
        finally:
            elapsed = (perf_counter() - started) * 1000
            route = getattr(scope.get("route"), "path", "unmatched")
            metric_method = method if method in {"GET", "HEAD", "POST", "PATCH", "OPTIONS", "PUT", "DELETE"} else "OTHER"
            key = f"{metric_method} {route}"
            with metrics_lock:
                row = metrics[key]
                row["requests"] += 1
                row["errors"] += int(status >= 400)
                row["total_ms"] += elapsed
                row["max_ms"] = max(row["max_ms"], elapsed)
            logger.info("request method=%s route=%s status=%s elapsed_ms=%.2f", method, route, status, elapsed)
