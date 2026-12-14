"""Async HTTP client for the wlanpi-core API, forwarding the client's JWT."""

import json
import logging
import re
import ssl
from pathlib import Path
from typing import Any, Optional

import httpx
from mcp.server.mcpserver.exceptions import ResourceError, ToolError

from wlanpi_mcp.auth.token_context import get_token
from wlanpi_mcp.config import Settings

log = logging.getLogger(__name__)

_client: Optional["CoreClient"] = None

_PATH_SEGMENT_RE = re.compile(r"[A-Za-z0-9_.-]+")

#: Cap on a non-JSON error body quoted back (e.g. an nginx HTML error page).
_MAX_TEXT_DETAIL = 500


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


def path_segment(value: str) -> str:
    """
    Return value for use as one wlanpi-core URL path segment.

    Interface names and config IDs use only letters, digits, '_', '.' and
    '-'. Any other character, or a '.' or '..' segment that httpx would
    collapse, could send the request to a different core route, so the value
    is refused before any request is sent.
    """
    if value in (".", "..") or not _PATH_SEGMENT_RE.fullmatch(value):
        raise ToolError(f"invalid name: {value!r}")
    return value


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

    def __init__(self, settings: Settings) -> None:
        self._settings = settings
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

    def current_token(self) -> str:
        """
        Return the wlanpi-core token for this request, by the same rule as REST calls.

        Public so non-HTTP core transports (the capture WebSocket, which sends
        the token in its first message) reuse this resolution instead of
        duplicating it. Raises MissingTokenError (a RuntimeError) when no token
        is available.
        """
        return self._current_token()

    def _current_token(self) -> str:
        token = get_token() or self._settings.WLANPI_CORE_TOKEN
        if not token:
            raise MissingTokenError(
                "No wlanpi-core token available. Connect with "
                "'Authorization: Bearer <token>' (HTTP) or set WLANPI_CORE_TOKEN "
                "(stdio). Tokens are issued by wlanpi-core at /api/v1/auth/token."
            )
        return token

    async def _request(self, method: str, path: str, **kwargs: Any) -> Any:
        response = await self._send(method, path, **kwargs)
        try:
            return response.json()
        except ValueError as exc:
            raise CoreBadResponseError(
                f"wlanpi-core returned {response.status_code} with a body "
                f"that is not JSON: {exc}"
            ) from exc

    async def _send(self, method: str, path: str, **kwargs: Any) -> httpx.Response:
        headers = {
            **kwargs.get("headers", {}),
            "Authorization": f"Bearer {self._current_token()}",
        }
        try:
            response = await self._http.request(
                method, path, **{**kwargs, "headers": headers}
            )
        except httpx.TransportError as exc:
            what = str(exc) or type(exc).__name__
            if isinstance(exc, httpx.TimeoutException):
                message = f"wlanpi-core did not answer in time ({what})"
            else:
                message = f"wlanpi-core unreachable: {what}"
            raise CoreUnavailableError(message) from exc
        if not response.is_success:
            raise CoreAPIError(response)
        return response
