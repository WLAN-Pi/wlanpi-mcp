"""Async HTTP client for the wlanpi-core API, forwarding the client's JWT."""

import asyncio
import json
import logging
import ssl
from pathlib import Path
from typing import Any, Optional
from urllib.parse import urlsplit

import httpx
from mcp.server.mcpserver.exceptions import ResourceError, ToolError

from wlanpi_mcp.auth.token_context import current_auth_state, get_token
from wlanpi_mcp.config import Settings
from wlanpi_mcp.oauth import (
    CredentialStore,
    OAuthError,
    StoredCredentials,
    refresh_credentials,
)

log = logging.getLogger(__name__)

_client: Optional["CoreClient"] = None

#: Cap on a non-JSON error body quoted back (e.g. an nginx HTML error page).
_MAX_TEXT_DETAIL = 500
#: Refresh stored stdio OAuth access tokens when fewer than this many seconds remain.
OAUTH_REFRESH_MARGIN_S = 60.0


class CoreAPIError(httpx.HTTPStatusError, ToolError, ResourceError):
    """
    A non-2xx response from wlanpi-core, with core's error detail intact.

    Subclasses HTTPStatusError so existing handlers still match. ``detail`` is
    FastAPI's ``detail`` as sent (a string or an object such as
    ``{"message", "outcomes"}``), else the whole JSON body, else the plain-text
    body (some deprecated routes return text). The message carries the status
    and detail, so the tool error the MCP client sees says what core said.
    """

    def __init__(self, response: httpx.Response) -> None:
        self.status_code = response.status_code
        self.detail = _error_detail(response)
        shown = (
            self.detail
            if isinstance(self.detail, str)
            else json.dumps(self.detail, separators=(",", ":"))
        )
        super().__init__(
            f"wlanpi-core returned {self.status_code}: {shown}",
            request=response.request,
            response=response,
        )


# The error classes below are ToolErrors and ResourceErrors on top of their
# httpx/stdlib base: mcp 2.1+ reports any other exception from a tool as a bare
# "Error executing tool X" (and from a resource as "Error reading resource
# <uri>"), dropping the message, while the base keeps existing handlers valid.


class MissingTokenError(RuntimeError, ToolError, ResourceError):
    """No wlanpi-core token is available."""


class CoreUnavailableError(httpx.TransportError, ToolError, ResourceError):
    """wlanpi-core could not be reached or did not answer in time."""


class CoreBadResponseError(ValueError, ToolError, ResourceError):
    """wlanpi-core answered 2xx with a body that is not JSON."""


def _error_detail(response: httpx.Response) -> Any:
    try:
        body = response.json()
    except ValueError:
        text = response.text.strip() or response.reason_phrase
        return text[:_MAX_TEXT_DETAIL]
    if isinstance(body, dict) and "detail" in body:
        return body["detail"]
    return body


def get_client() -> "CoreClient":
    """Return the initialized CoreClient, raising if not yet initialized."""
    if _client is None:
        raise RuntimeError("CoreClient not initialized — call init_client() first")
    return _client


def init_client(settings: Settings) -> "CoreClient":
    """Initialize and return the module-global CoreClient for the given settings."""
    global _client
    _client = CoreClient(settings)
    return _client


class CoreClient:
    """
    Async client for the wlanpi-core API.

    Auth is pure passthrough: the wlanpi-core JWT presented by the MCP client
    (captured by BearerTokenMiddleware, or WLANPI_CORE_TOKEN for stdio mode)
    is forwarded as the Bearer token on every request. wlanpi-core validates
    it — this server never mints or verifies tokens itself.
    """

    def __init__(
        self,
        settings: Settings,
        credential_store: CredentialStore | None = None,
    ) -> None:
        self._settings = settings
        self._store = (
            credential_store if credential_store is not None else CredentialStore()
        )
        self._refresh_lock = asyncio.Lock()
        ca = settings.WLANPI_CORE_CA
        verify: ssl.SSLContext | bool = (
            ssl.create_default_context(cafile=ca) if ca and Path(ca).is_file() else True
        )
        self._http = httpx.AsyncClient(
            base_url=settings.WLANPI_CORE_URL,
            verify=verify,
            timeout=30.0,
        )

    async def close(self) -> None:
        """Close the underlying HTTP client."""
        await self._http.aclose()

    async def get(self, path: str, **kwargs: Any) -> Any:
        """Send a GET request to the given wlanpi-core path."""
        return await self._request("GET", path, **kwargs)

    async def get_bytes(self, path: str, **kwargs: Any) -> tuple[bytes, str]:
        """
        GET a wlanpi-core path that returns a file rather than JSON.

        Returns (body, content type). Errors raise CoreAPIError like get().
        """
        response = await self._send("GET", path, **kwargs)
        return response.content, response.headers.get(
            "content-type", "application/octet-stream"
        )

    async def post(self, path: str, **kwargs: Any) -> Any:
        """Send a POST request to the given wlanpi-core path."""
        return await self._request("POST", path, **kwargs)

    async def patch(self, path: str, **kwargs: Any) -> Any:
        """Send a PATCH request to the given wlanpi-core path."""
        return await self._request("PATCH", path, **kwargs)

    async def delete(self, path: str, **kwargs: Any) -> Any:
        """Send a DELETE request to the given wlanpi-core path."""
        return await self._request("DELETE", path, **kwargs)

    def _oauth_issuer(self) -> str:
        parsed = urlsplit(self._settings.WLANPI_CORE_URL)
        host = parsed.hostname or "localhost"
        host_part = f"[{host}]" if ":" in host else host
        return f"https://{host_part}"

    def _ca_bundle(self) -> str | None:
        ca = self._settings.WLANPI_CORE_CA
        return ca if ca and Path(ca).is_file() else None

    def current_token(self) -> str:
        """
        Return the wlanpi-core token for this request, by the same rule as REST calls.

        Precedence: request contextvar (HTTP mode) > stored OAuth credentials
        (stdio mode) > ``WLANPI_CORE_TOKEN``. Public so non-HTTP core
        transports (the capture WebSocket, which sends the token in its first
        message) reuse this resolution instead of duplicating it. Raises
        MissingTokenError (a RuntimeError) when no token is available.
        """
        return self._current_token()

    def _current_token(self) -> str:
        http_token = get_token()
        if http_token:
            return http_token
        stored = self._store.load(self._oauth_issuer())
        if stored is not None:
            return stored.access_token
        if self._settings.WLANPI_CORE_TOKEN:
            return self._settings.WLANPI_CORE_TOKEN
        raise MissingTokenError(
            "No wlanpi-core token available. Connect with "
            "'Authorization: Bearer <token>' (HTTP), run 'wlanpi-mcp login' "
            "(stdio OAuth), or set WLANPI_CORE_TOKEN (stdio)."
        )

    async def _refresh_stored_credentials(
        self, stale_access_token: str | None = None
    ) -> StoredCredentials:
        issuer = self._oauth_issuer()
        async with self._refresh_lock:
            current = self._store.load(issuer)
            if (
                current is not None
                and stale_access_token is not None
                and current.access_token != stale_access_token
                and not current.is_expiring(margin_seconds=OAUTH_REFRESH_MARGIN_S)
            ):
                return current
            return await refresh_credentials(
                issuer,
                store=self._store,
                ca_bundle=self._ca_bundle(),
            )

    async def _resolve_token_async(self) -> tuple[str, bool]:
        """Resolve ``(token, from_oauth_store)`` with proactive stdio refresh."""
        http_token = get_token()
        if http_token:
            return http_token, False

        stored = self._store.load(self._oauth_issuer())
        if stored is not None:
            if stored.is_expiring(margin_seconds=OAUTH_REFRESH_MARGIN_S):
                try:
                    stored = await self._refresh_stored_credentials(
                        stale_access_token=stored.access_token
                    )
                except OAuthError as exc:
                    if not self._settings.WLANPI_CORE_TOKEN:
                        raise MissingTokenError(
                            f"Stored OAuth credentials could not be refreshed ({exc}). "
                            "Run 'wlanpi-mcp login' to sign in again."
                        ) from exc
                    return self._settings.WLANPI_CORE_TOKEN, False
            return stored.access_token, True

        if self._settings.WLANPI_CORE_TOKEN:
            return self._settings.WLANPI_CORE_TOKEN, False

        raise MissingTokenError(
            "No wlanpi-core token available. Connect with "
            "'Authorization: Bearer <token>' (HTTP), run 'wlanpi-mcp login' "
            "(stdio OAuth), or set WLANPI_CORE_TOKEN (stdio)."
        )

    async def _request(self, method: str, path: str, **kwargs: Any) -> Any:
        response = await self._send(method, path, **kwargs)
        try:
            return response.json()
        except ValueError as exc:
            raise CoreBadResponseError(
                f"wlanpi-core returned {response.status_code} with a body "
                f"that is not JSON: {exc}"
            ) from exc

    async def _dispatch_once(
        self, method: str, path: str, token: str, **kwargs: Any
    ) -> httpx.Response:
        headers = {
            **kwargs.get("headers", {}),
            "Authorization": f"Bearer {token}",
        }
        try:
            return await self._http.request(
                method, path, **{**kwargs, "headers": headers}
            )
        except httpx.TransportError as exc:
            what = str(exc) or type(exc).__name__
            if isinstance(exc, httpx.TimeoutException):
                message = f"wlanpi-core did not answer in time ({what})"
            else:
                message = f"wlanpi-core unreachable: {what}"
            raise CoreUnavailableError(message) from exc

    async def _send(self, method: str, path: str, **kwargs: Any) -> httpx.Response:
        token, from_oauth = await self._resolve_token_async()
        response = await self._dispatch_once(method, path, token, **kwargs)
        if response.status_code == 401 and from_oauth:
            # Stdio-only single refresh-on-401 (HTTP mode never retries).
            try:
                refreshed = await self._refresh_stored_credentials(
                    stale_access_token=token
                )
            except OAuthError:
                raise CoreAPIError(response) from None
            response = await self._dispatch_once(
                method, path, refreshed.access_token, **kwargs
            )
        if not response.is_success:
            if response.status_code == 401:
                auth_state = current_auth_state.get()
                if auth_state is not None:
                    auth_state.mark_invalid()
            raise CoreAPIError(response)
        return response
