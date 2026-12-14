"""
Per-request wlanpi-core JWT and validation state captured from the inbound MCP request.

BearerTokenMiddleware validates the presented Bearer token with wlanpi-core's
``GET /api/v1/auth/whoami`` (cached briefly) and sets ``current_token``,
``current_request``, and ``current_auth_state`` around the downstream app.
The MCP SDK runs each request's handler in the context of the task that
received it, so concurrent requests stay isolated from each other.
"""

from collections.abc import Callable
from contextvars import ContextVar
from dataclasses import dataclass

from starlette.requests import Request


@dataclass
class TokenAuthState:
    """Mutable per-request auth state shared between middleware and CoreClient."""

    invalidated: bool = False
    evict: Callable[[], None] | None = None

    def mark_invalid(self) -> None:
        """Flag this request's token as rejected by core and evict its cache entry."""
        self.invalidated = True
        if self.evict is not None:
            self.evict()


current_token: ContextVar[str | None] = ContextVar("wlanpi_core_token", default=None)
current_request: ContextVar[Request | None] = ContextVar("wlanpi_request", default=None)
current_auth_state: ContextVar[TokenAuthState | None] = ContextVar(
    "wlanpi_auth_state", default=None
)


def get_token() -> str | None:
    """Return the current request's wlanpi-core JWT, or None."""
    return current_token.get()
