"""Starlette middleware validating wlanpi-core Bearer tokens at the MCP edge."""

import hashlib
import ssl
import time
from collections import OrderedDict
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import httpx
from mcp.server.auth.middleware.bearer_auth import AuthenticatedUser
from mcp.server.auth.provider import AccessToken
from starlette.authentication import AuthCredentials
from starlette.datastructures import Headers
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from wlanpi_mcp.auth.token_context import (
    TokenAuthState,
    current_auth_state,
    current_request,
    current_token,
)
from wlanpi_mcp.config import Settings, get_settings

#: Path prefixes served without a Bearer token because the route itself checks
#: a one-time ticket (tools/capture_file.py DOWNLOAD_PREFIX,
#: tools/profiler_reports.py REPORT_PREFIX). Keep in sync.
TICKET_PATH_PREFIXES = ("/pcap/", "/profiler-report/")

#: Exact paths served without a Bearer token for RFC 9728 OAuth 2.0 Protected
#: Resource Metadata discovery.
PUBLIC_METADATA_PATHS = (
    "/.well-known/oauth-protected-resource",
    "/.well-known/oauth-protected-resource/mcp",
)

#: Maximum time (seconds) a core whoami validation result is cached.
VALIDATION_CACHE_TTL_S = 30.0
#: Maximum entries retained in the bounded LRU token validation cache.
VALIDATION_CACHE_MAX_ENTRIES = 1024
#: Core endpoint returning {did, usr, cid, aud, scope, exp} for a Bearer token
#: (plan section 1.1 / CORE-4b contract).
WHOAMI_PATH = "/api/v1/auth/whoami"


def _normalize_resource_url(url: str) -> str:
    """Normalize a resource URL (lowercase scheme/host, default port and trailing slash removed)."""
    parsed = urlsplit(url.strip())
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    if ":" in host:
        host = f"[{host}]"
    try:
        port = parsed.port
    except ValueError:
        port = None
    if (scheme == "https" and port == 443) or (scheme == "http" and port == 80):
        port = None
    netloc = f"{host}:{port}" if port is not None else host
    path = parsed.path.rstrip("/") or "/"
    if path == "/":
        return f"{scheme}://{netloc}/"
    return f"{scheme}://{netloc}{path}"


def _audience_allows_mcp(claims: dict[str, Any], settings: Settings) -> bool:
    """Return True if the token's ``aud`` claim permits access to this MCP resource."""
    aud = claims.get("aud")
    if aud is None:
        return settings.WLANPI_MCP_ACCEPT_LEGACY_TOKENS
    if isinstance(aud, str):
        audiences = [aud]
    elif isinstance(aud, list):
        audiences = [item for item in aud if isinstance(item, str)]
    else:
        return False
    expected = _normalize_resource_url(settings.mcp_resource_url)
    return any(_normalize_resource_url(item) == expected for item in audiences)


class TokenValidationCache:
    """Bounded LRU cache mapping ``sha256(token)`` to a monotonic expiry timestamp."""

    def __init__(self, max_entries: int = VALIDATION_CACHE_MAX_ENTRIES) -> None:
        """Create an empty cache with the given entry cap."""
        self._max_entries = max_entries
        self._entries: OrderedDict[str, float] = OrderedDict()

    def is_valid(self, fingerprint: str) -> bool:
        """Return True if ``fingerprint`` is cached and unexpired."""
        expires_at = self._entries.get(fingerprint)
        if expires_at is None:
            return False
        if time.monotonic() >= expires_at:
            self._entries.pop(fingerprint, None)
            return False
        self._entries.move_to_end(fingerprint)
        return True

    def put(self, fingerprint: str, ttl_seconds: float) -> None:
        """Cache ``fingerprint`` for ``ttl_seconds`` (evicting oldest if full)."""
        if ttl_seconds <= 0:
            self._entries.pop(fingerprint, None)
            return
        self._entries[fingerprint] = time.monotonic() + ttl_seconds
        self._entries.move_to_end(fingerprint)
        while len(self._entries) > self._max_entries:
            self._entries.popitem(last=False)

    def evict(self, fingerprint: str) -> None:
        """Remove ``fingerprint`` from the cache if present."""
        self._entries.pop(fingerprint, None)

    def clear(self) -> None:
        """Remove all cached entries."""
        self._entries.clear()


def _principal_for(fingerprint: str) -> AuthenticatedUser:
    """
    Represent the connecting token as an ASGI principal.

    The principal is keyed by the sha256 fingerprint of the token itself.
    The raw token stays out of the principal object; it already lives in the
    contextvar for outbound core API calls.
    """
    return AuthenticatedUser(
        AccessToken(token=fingerprint, client_id=fingerprint, scopes=[])
    )


def _invalid_token_response(settings: Settings, detail: str) -> JSONResponse:
    metadata_url = settings.protected_resource_metadata_url()
    return JSONResponse(
        {"detail": detail},
        status_code=401,
        headers={
            "WWW-Authenticate": (
                f'Bearer error="invalid_token", resource_metadata="{metadata_url}"'
            )
        },
    )


class BearerTokenMiddleware:
    """
    Validate wlanpi-core Bearer tokens at the MCP edge and stash per-request context.

    On cache miss, validates the presented token against wlanpi-core's
    ``GET /api/v1/auth/whoami`` and caches ``sha256(token)`` for
    ``min(30 s, exp - now)`` in a bounded LRU. If wlanpi-core rejects a cached
    token with 401 mid-request during a tool or resource call, ``CoreClient``
    marks the per-request ``TokenAuthState`` and evicts the cache entry, and
    this middleware's ASGI ``send`` wrapper turns the pending 200 JSON-RPC
    response into HTTP 401 with ``WWW-Authenticate`` so OAuth clients refresh
    or re-authenticate.

    Pure ASGI middleware (not BaseHTTPMiddleware) so the downstream app runs
    in the same task and contextvars stay isolated per request.
    """

    def __init__(
        self,
        app: ASGIApp,
        settings: Settings | None = None,
        cache: TokenValidationCache | None = None,
    ) -> None:
        """Initialize the middleware with optional settings and validation cache."""
        self.app = app
        self._settings = settings
        self._cache = cache if cache is not None else TokenValidationCache()
        self._http: httpx.AsyncClient | None = None

    def _current_settings(self) -> Settings:
        return self._settings if self._settings is not None else get_settings()

    def _http_client(self, settings: Settings) -> httpx.AsyncClient:
        if self._http is None:
            ca = settings.WLANPI_CORE_CA
            verify: ssl.SSLContext | bool = (
                ssl.create_default_context(cafile=ca)
                if ca and Path(ca).is_file()
                else True
            )
            self._http = httpx.AsyncClient(
                base_url=settings.WLANPI_CORE_URL,
                verify=verify,
                timeout=10.0,
            )
        return self._http

    async def _validate_with_core(
        self, token: str, fingerprint: str, settings: Settings
    ) -> JSONResponse | None:
        """Validate ``token`` via core ``whoami``; return an error response or None."""
        if self._cache.is_valid(fingerprint):
            return None

        client = self._http_client(settings)
        try:
            response = await client.get(
                WHOAMI_PATH,
                headers={"Authorization": f"Bearer {token}"},
            )
        except httpx.TransportError:
            return JSONResponse(
                {"detail": "wlanpi-core unavailable; unable to validate token."},
                status_code=503,
            )

        if response.status_code == 401:
            return _invalid_token_response(
                settings, "Bearer token is invalid, expired, or revoked."
            )
        if not response.is_success:
            return JSONResponse(
                {
                    "detail": f"wlanpi-core returned {response.status_code} during token validation."
                },
                status_code=503,
            )

        try:
            claims = response.json()
        except ValueError:
            return JSONResponse(
                {"detail": "wlanpi-core returned a non-JSON whoami response."},
                status_code=503,
            )
        if not isinstance(claims, dict):
            return JSONResponse(
                {"detail": "wlanpi-core returned an invalid whoami payload."},
                status_code=503,
            )

        if not _audience_allows_mcp(claims, settings):
            return _invalid_token_response(
                settings, "Bearer token audience does not include this MCP resource."
            )

        exp = claims.get("exp")
        if isinstance(exp, (int, float)):
            ttl = min(VALIDATION_CACHE_TTL_S, float(exp) - time.time())
        else:
            ttl = VALIDATION_CACHE_TTL_S
        self._cache.put(fingerprint, ttl)
        return None

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        """Enforce Origin checks, validate Bearer tokens, and convert mid-request 401s."""
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        path = scope.get("path", "")

        # One-time download links carry no JWT: the route admits only a
        # ticket minted by an authenticated tool call. RFC 9728 protected
        # resource metadata is public by specification.
        if path.startswith(TICKET_PATH_PREFIXES) or path in PUBLIC_METADATA_PATHS:
            await self.app(scope, receive, send)
            return

        headers = Headers(scope=scope)
        settings = self._current_settings()

        # DNS-rebinding protection in the SDK stays off because the appliance
        # answers to multiple host names; reject unexpected browser Origins on
        # /mcp instead. Non-browser clients (mcp-remote, opencode, CLI) omit Origin.
        if (path == "/mcp" or path.startswith("/mcp/")) and "origin" in headers:
            origin = headers["origin"].strip()
            if origin not in settings.allowed_origins():
                response = JSONResponse(
                    {"detail": "Origin not allowed."},
                    status_code=403,
                )
                await response(scope, receive, send)
                return

        auth = headers.get("authorization", "")
        token = (
            auth.removeprefix("Bearer ").strip() if auth.startswith("Bearer ") else ""
        )

        if not token:
            metadata_url = settings.protected_resource_metadata_url()
            response = JSONResponse(
                {
                    "detail": (
                        "Missing Bearer token. Obtain a JWT from wlanpi-core "
                        "(POST /api/v1/auth/token) or via OAuth and send it as "
                        "'Authorization: Bearer <token>'."
                    )
                },
                status_code=401,
                headers={
                    "WWW-Authenticate": f'Bearer resource_metadata="{metadata_url}"'
                },
            )
            await response(scope, receive, send)
            return

        fingerprint = hashlib.sha256(token.encode()).hexdigest()
        error_response = await self._validate_with_core(token, fingerprint, settings)
        if error_response is not None:
            await error_response(scope, receive, send)
            return

        scope["user"] = _principal_for(fingerprint)
        scope["auth"] = AuthCredentials()

        auth_state = TokenAuthState(evict=lambda: self._cache.evict(fingerprint))
        suppressed = False

        async def send_wrapper(message: Message) -> None:
            nonlocal suppressed
            if message["type"] == "http.response.start" and auth_state.invalidated:
                suppressed = True
                rejection = _invalid_token_response(
                    settings, "Bearer token expired or was revoked."
                )
                await rejection(scope, receive, send)
                return
            if suppressed:
                return
            await send(message)

        ctx_token = current_token.set(token)
        req_token = current_request.set(Request(scope))
        state_token = current_auth_state.set(auth_state)
        try:
            await self.app(scope, receive, send_wrapper)
        finally:
            current_auth_state.reset(state_token)
            current_request.reset(req_token)
            current_token.reset(ctx_token)
