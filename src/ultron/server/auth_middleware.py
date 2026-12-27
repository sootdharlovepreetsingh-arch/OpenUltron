"""API key authentication middleware for the Ultron server."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import os
import secrets
import time
from urllib.parse import urlsplit

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse

logger = logging.getLogger(__name__)

_WS_AUTH_PROTOCOL = "ultron.auth.v1"
_WS_KEY_PROTOCOL_PREFIX = "openjarvis.key.b64url."

_SESSION_COOKIE = "__Host-ultron-session"
_SESSION_TTL = 365 * 24 * 60 * 60
_PAIR_TTL = 15 * 60
_PAIR_LIMIT = 16
_PAIR_HEADERS = {
    "Cache-Control": "no-store",
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Content-Security-Policy": (
        "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; "
        "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
    ),
}

_PAIR_PAGE = """<!doctype html>
<html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Connect Ultron</title>
<style>body{margin:0;background:#101827;color:#edf5ff;font:17px system-ui,sans-serif;
display:grid;place-items:center;min-height:100vh}main{box-sizing:border-box;width:min(92%,430px);
padding:28px;border:1px solid #25445e;border-radius:20px;background:#172439}
h1{margin:0 0 12px}p{line-height:1.5;color:#c2d2e5}
button,a{display:block;box-sizing:border-box;width:100%;text-align:center;border:0;
border-radius:10px;background:#21b9d3;color:#071c27;padding:15px;font:bold 17px system-ui;
text-decoration:none;margin:14px 0}button:disabled{opacity:.5}
small{color:#b4c5d9}#logout{background:#2d4057;color:white}</style>
<main><h1>Connect Ultron</h1><p>Open this page in your regular browser, not a private tab.
Tap Connect once, then add Ultron to your Home Screen. Your private sign-in stays remembered.</p>
<button id="connect" disabled>Connect this device</button><p id="status" role="status"></p>
<a href="/">Open Ultron</a><button id="logout">Disconnect this browser</button>
<small>Pairing links expire after 15 minutes and can only be used once.</small></main>
<script>
const connect=document.getElementById('connect'),status=document.getElementById('status');
const token=location.hash.slice(1);
if(token){connect.disabled=false;}else{status.textContent='Already paired? Open Ultron. Otherwise use your private pairing link.';}
connect.onclick=async()=>{connect.disabled=true; status.textContent='Connecting…';
try{const r=await fetch('/api/pair/redeem',{method:'POST',headers:{'Content-Type':'application/json'},
body:JSON.stringify({token})}); if(!r.ok)throw Error();
history.replaceState(null,'','/api/pair'); location.replace('/');
}catch(e){status.textContent='This link has expired or was already used. Request a new pairing link.';}};
document.getElementById('logout').onclick=async()=>{await fetch('/api/pair/logout',{method:'POST',
headers:{'Content-Type':'application/json'},body:'{}'});status.textContent='This browser is disconnected.';};
</script></html>"""


def _cloud_origin(headers) -> str:
    """Return an explicitly configured HTTPS origin matching this request's Host."""
    if os.environ.get("OPENJARVIS_CLOUD_PUBLIC") != "1":
        return ""
    host = headers.get("host", "").lower()
    for raw in os.environ.get("ULTRON_ALLOWED_ORIGINS", "").split(","):
        origin = raw.strip().rstrip("/")
        parsed = urlsplit(origin)
        if parsed.scheme == "https" and parsed.netloc.lower() == host and not parsed.path:
            return origin
    return ""


def _cookie_origin_ok(headers, *, require_origin: bool) -> bool:
    """Cookie credentials are same-origin only; never trust an arbitrary Host."""
    origin = _cloud_origin(headers)
    if not origin or headers.get("sec-fetch-site") not in (None, "same-origin", "none"):
        return False
    presented = headers.get("origin")
    return presented == origin if presented is not None or require_origin else True


def _session_sign(key: str, payload: str) -> str:
    return hmac.new(key.encode(), ("ultron-browser-session-v1:" + payload).encode(),
                    hashlib.sha256).hexdigest()


def _new_session(key: str) -> str:
    payload = f"{int(time.time()) + _SESSION_TTL}.{secrets.token_urlsafe(24)}"
    return f"{payload}.{_session_sign(key, payload)}"


def _session_valid(token: str, key: str) -> bool:
    if not token or not key or len(token) > 160:
        return False
    try:
        expiry, nonce, sig = token.split(".")
        if int(expiry) <= int(time.time()) or not nonce:
            return False
    except (ValueError, TypeError):
        return False
    return _api_keys_match(sig, _session_sign(key, f"{expiry}.{nonce}"))


def _bearer_valid(headers, expected: str) -> bool:
    scheme, _, token = headers.get("authorization", "").partition(" ")
    return bool(expected and scheme.lower() == "bearer" and _api_keys_match(token, expected))


def _api_keys_match(presented: str, expected: str) -> bool:
    """Compare API keys as bytes so non-ASCII values do not raise ``TypeError``."""
    try:
        presented_bytes = presented.encode("utf-8")
        expected_bytes = expected.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return secrets.compare_digest(presented_bytes, expected_bytes)


class AuthMiddleware(BaseHTTPMiddleware):
    """Validates ``Authorization: Bearer <key>`` on ``/v1/*`` and ``/api/*`` routes.

    Webhook routes and health checks are exempt — they use
    per-channel signature verification instead.
    """

    def __init__(self, app, api_key: str = "") -> None:  # noqa: ANN001
        super().__init__(app)
        self._api_key = api_key or os.environ.get("OPENJARVIS_API_KEY", "")
        # Single-use pairing challenges live in the process only. A restart
        # invalidates unredeemed links, not signed browser sessions.
        self._pair_tokens: dict[str, float] = {}

    async def _pair(self, request: Request):
        path = request.url.path
        if not self._api_key or not _cloud_origin(request.headers):
            return JSONResponse({"detail": "Not found"}, status_code=404)
        if path == "/api/pair" and request.method == "GET":
            return HTMLResponse(_PAIR_PAGE, headers=_PAIR_HEADERS)
        if request.method != "POST":
            return JSONResponse({"detail": "Method not allowed"}, status_code=405,
                                headers=_PAIR_HEADERS)
        if path == "/api/pair/create":
            if (not _bearer_valid(request.headers, self._api_key)
                or not _cookie_origin_ok(request.headers, require_origin=False)):
                return JSONResponse({"detail": "Owner key required"}, status_code=401,
                                    headers=_PAIR_HEADERS)
            now = time.monotonic()
            self._pair_tokens = {k: v for k, v in self._pair_tokens.items() if v > now}
            if len(self._pair_tokens) >= _PAIR_LIMIT:
                return JSONResponse({"detail": "Too many pending links"}, status_code=429,
                                    headers=_PAIR_HEADERS)
            token = secrets.token_urlsafe(32)
            self._pair_tokens[hashlib.sha256(token.encode()).hexdigest()] = now + _PAIR_TTL
            return JSONResponse({"token": token, "expires_in": _PAIR_TTL}, headers=_PAIR_HEADERS)
        if not _cookie_origin_ok(request.headers, require_origin=True):
            return JSONResponse({"detail": "Origin not allowed"}, status_code=403,
                                headers=_PAIR_HEADERS)
        if path == "/api/pair/logout":
            response = JSONResponse({"ok": True}, headers=_PAIR_HEADERS)
            response.delete_cookie(_SESSION_COOKIE, path="/", secure=True, httponly=True,
                                   samesite="strict")
            return response
        if path != "/api/pair/redeem" or not request.headers.get("content-type", "").lower().startswith("application/json"):
            return JSONResponse({"detail": "Invalid request"}, status_code=400,
                                headers=_PAIR_HEADERS)
        try:
            body = bytearray()
            async for chunk in request.stream():
                body.extend(chunk)
                if len(body) > 1024:
                    raise ValueError
            token = json.loads(body).get("token", "")
            if not isinstance(token, str) or len(token) != 43:
                raise ValueError
        except (ValueError, TypeError, AttributeError):
            return JSONResponse({"detail": "Invalid pairing link"}, status_code=400,
                                headers=_PAIR_HEADERS)
        expires = self._pair_tokens.pop(hashlib.sha256(token.encode()).hexdigest(), 0)
        if expires <= time.monotonic():
            return JSONResponse({"detail": "Expired or used pairing link"}, status_code=401,
                                headers=_PAIR_HEADERS)
        response = JSONResponse({"ok": True}, headers=_PAIR_HEADERS)
        response.set_cookie(_SESSION_COOKIE, _new_session(self._api_key), max_age=_SESSION_TTL,
                            path="/", secure=True, httponly=True, samesite="strict")
        return response

    async def dispatch(self, request: Request, call_next):  # noqa: ANN001
        # Browser CORS preflights never carry Authorization, and rejecting
        # them here means they never reach CORSMiddleware to get
        # Access-Control-Allow-* headers, breaking cross-origin access
        # outright (#758). Do not exempt arbitrary OPTIONS requests: a real
        # preflight is identified by both headers required by the CORS protocol.
        if self._is_cors_preflight(request):
            return await call_next(request)
        if request.url.path in ("/api/pair", "/api/pair/create", "/api/pair/redeem", "/api/pair/logout"):
            return await self._pair(request)
        if self._api_key and self._requires_auth(request.url.path):
            if (_cookie_origin_ok(request.headers, require_origin=request.method not in ("GET", "HEAD"))
                and _session_valid(request.cookies.get(_SESSION_COOKIE, ""), self._api_key)):
                return await call_next(request)
            auth = request.headers.get("Authorization", "")
            if not auth:
                return JSONResponse(
                    {"detail": "Missing Authorization header"},
                    status_code=401,
                )
            scheme, _, token = auth.partition(" ")
            # Constant-time comparison to avoid leaking the key via timing.
            if scheme.lower() != "bearer" or not _api_keys_match(token, self._api_key):
                return JSONResponse(
                    {"detail": "Invalid API key"},
                    status_code=401,
                )
        return await call_next(request)

    @staticmethod
    def _is_cors_preflight(request: Request) -> bool:
        return (
            request.method == "OPTIONS"
            and bool(request.headers.get("Origin"))
            and bool(request.headers.get("Access-Control-Request-Method"))
        )

    @staticmethod
    def _requires_auth(path: str) -> bool:
        """Protect API routes, metrics and API docs; leave the UI/health open.

        ``/metrics`` exposes request/token counters that should not be readable
        by unauthenticated clients, so it is gated alongside ``/v1`` and
        ``/api``. ``/health`` stays open for liveness probes.

        The OpenAPI schema and its viewers (``/openapi.json``, ``/docs``,
        ``/redoc``) are gated too: on an exposed deployment they hand an
        unauthenticated client a complete map of every route, parameter and
        payload shape — useful reconnaissance for probing the authenticated
        endpoints. This only applies when an API key is configured at all, so
        keyless local use is unchanged.
        """
        return (
            path.startswith("/v1/")
            or path.startswith("/api/")
            or path == "/metrics"
            or path.startswith("/metrics/")
            or path in ("/openapi.json", "/docs", "/redoc")
            or path.startswith("/docs/")
            or path.startswith("/redoc/")
        )


def generate_api_key() -> str:
    """Generate a new API key with ``oj_sk_`` prefix."""
    return f"oj_sk_{secrets.token_urlsafe(32)}"


def check_bind_safety(host: str, *, api_key: str) -> None:
    """Refuse to bind non-loopback without an API key.

    Raises ``SystemExit`` if *host* is not a loopback address and
    *api_key* is empty.
    """
    import ipaddress
    import sys

    try:
        is_loop = ipaddress.ip_address(host).is_loopback
    except ValueError:
        is_loop = host in ("localhost", "")

    if not is_loop and not api_key:
        logger.error(
            "Binding to %s requires OPENJARVIS_API_KEY to be set. "
            "Run: ultron auth generate-key",
            host,
        )
        sys.exit(1)


def _websocket_key_protocol(api_key: str) -> str:
    """Encode an API key as a browser-safe WebSocket protocol token."""
    try:
        encoded = base64.urlsafe_b64encode(api_key.encode("utf-8")).decode("ascii")
    except UnicodeEncodeError:
        return ""
    return f"{_WS_KEY_PROTOCOL_PREFIX}{encoded.rstrip('=')}"


def _offered_websocket_auth(websocket) -> tuple[str, str | None]:  # noqa: ANN001
    """Return the credential protocol and protocol to negotiate, if well formed.

    ASGI exposes the complete, flattened protocol offer in ``scope``. Reading
    it avoids ambiguity from repeated ``Sec-WebSocket-Protocol`` header fields.
    Exactly one stable protocol marker and one encoded credential are required.
    """
    offered = getattr(websocket, "scope", {}).get("subprotocols", [])
    if not isinstance(offered, (list, tuple)) or len(offered) != 2:
        return "", None
    if offered.count(_WS_AUTH_PROTOCOL) != 1:
        return "", None
    credentials = [
        protocol
        for protocol in offered
        if isinstance(protocol, str) and protocol != _WS_AUTH_PROTOCOL
    ]
    if len(credentials) != 1 or not credentials[0].startswith(_WS_KEY_PROTOCOL_PREFIX):
        return "", None
    if credentials[0] == _WS_KEY_PROTOCOL_PREFIX:
        return "", None
    return credentials[0], _WS_AUTH_PROTOCOL


def authenticate_websocket(
    websocket,  # noqa: ANN001
    expected_key: str,
) -> tuple[bool, str | None]:
    """Authenticate a WebSocket and return its negotiated auth subprotocol.

    Programmatic clients can send ``Authorization: Bearer <key>``. Browser
    clients, which cannot set that header, offer ``ultron.auth.v1`` plus a
    marked, unpadded base64url encoding of the UTF-8 key. The encoding only
    makes the credential valid subprotocol syntax; it does not make it secret.
    """
    credential_protocol, selected_protocol = _offered_websocket_auth(websocket)

    # Match AuthMiddleware's local, keyless behavior. If a stale client still
    # offers a well-formed auth protocol, negotiate it so the browser does not
    # fail an otherwise allowed handshake.
    if not expected_key:
        return True, selected_protocol

    auth = websocket.headers.get("authorization", "")
    scheme, _, header_token = auth.partition(" ")
    header_valid = scheme.lower() == "bearer" and _api_keys_match(
        header_token, expected_key
    )

    expected_protocol = _websocket_key_protocol(expected_key)
    protocol_valid = bool(credential_protocol and expected_protocol) and (
        _api_keys_match(credential_protocol, expected_protocol)
    )
    cookie_valid = (
        _cookie_origin_ok(websocket.headers, require_origin=True)
        and _session_valid(getattr(websocket, "cookies", {}).get(_SESSION_COOKIE, ""), expected_key)
    )
    return header_valid or protocol_valid or cookie_valid, selected_protocol


def websocket_authorized(websocket, expected_key: str) -> bool:  # noqa: ANN001
    """Return ``True`` if a WebSocket connection presents the expected key.

    ``AuthMiddleware`` is a ``BaseHTTPMiddleware`` and never sees WebSocket
    upgrade requests, so streaming endpoints must check the token themselves
    in the handshake before calling ``websocket.accept()``.

    When *expected_key* is empty, authentication is disabled (the loopback /
    local-only default, matching :class:`AuthMiddleware`) and all connections
    are allowed. See :func:`authenticate_websocket` for the supported
    credential transports. URL query parameters are deliberately not accepted
    because request targets commonly appear in access logs and browser history.
    """
    return authenticate_websocket(websocket, expected_key)[0]
