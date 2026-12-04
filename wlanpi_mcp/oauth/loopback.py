"""Single-request loopback HTTP listener for OAuth 2.1 authorization callbacks."""

import hmac
import select
import time
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, HTTPServer
from types import TracebackType
from typing import Any
from urllib.parse import parse_qs, urlsplit

_SUCCESS_HTML = (
    b"<!doctype html><html><head><meta charset='utf-8'>"
    b"<title>WLAN Pi OAuth</title></head>"
    b"<body><h1>Authorization complete</h1>"
    b"<p>You may close this tab and return to your terminal.</p></body></html>"
)
_ERROR_HTML = (
    b"<!doctype html><html><head><meta charset='utf-8'>"
    b"<title>WLAN Pi OAuth Error</title></head>"
    b"<body><h1>Authorization failed</h1>"
    b"<p>Return to your terminal for details.</p></body></html>"
)


class OAuthError(RuntimeError):
    """Base error raised by the OAuth 2.1 client."""

    def __init__(self, error: str, description: str = "") -> None:
        """Initialize with an RFC 6749 error code and optional description."""
        self.error = error
        self.description = description
        message = f"{error}: {description}" if description else error
        super().__init__(message)


class OAuthCallbackError(OAuthError):
    """Raised when the loopback callback fails, mismatches state, or times out."""


@dataclass(frozen=True)
class CallbackResult:
    """Validated authorization code returned to the loopback callback."""

    code: str
    state: str
    iss: str | None = None


class LoopbackCallbackServer:
    """Ephemeral ``127.0.0.1`` HTTP server accepting a single ``/callback`` request."""

    def __init__(self, host: str = "127.0.0.1", path: str = "/callback") -> None:
        """Bind an HTTP listener on ``host`` using an OS-assigned ephemeral port."""
        self._host = host
        self._path = path
        self._received: dict[str, list[str]] | None = None
        self._handled = False
        self._server = self._build_server()

    def _build_server(self) -> HTTPServer:
        parent = self

        class _Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                parsed = urlsplit(self.path)
                if parsed.path != parent._path:
                    self.send_response(404)
                    self.end_headers()
                    return
                parent._received = parse_qs(parsed.query, keep_blank_values=True)
                parent._handled = True
                has_error = (
                    "error" in parent._received or "code" not in parent._received
                )
                body = _ERROR_HTML if has_error else _SUCCESS_HTML
                self.send_response(400 if has_error else 200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format: str, *args: Any) -> None:
                # Never log callback query parameters (authorization codes).
                return

        server = HTTPServer((self._host, 0), _Handler)
        server.allow_reuse_address = True
        return server

    @property
    def port(self) -> int:
        """Return the ephemeral TCP port assigned by the OS."""
        return int(self._server.server_address[1])

    @property
    def redirect_uri(self) -> str:
        """Return the full ``http://127.0.0.1:<port>/callback`` redirect URI."""
        return f"http://{self._host}:{self.port}{self._path}"

    def wait_for_callback(
        self, expected_state: str, timeout: float = 180.0
    ) -> CallbackResult:
        """Wait for a single callback request, validating ``state`` and ``code``."""
        deadline = time.monotonic() + timeout
        while not self._handled:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise OAuthCallbackError(
                    "timeout",
                    f"Timed out waiting for OAuth callback after {timeout:g}s.",
                )
            ready, _, _ = select.select(
                [self._server.fileno()], [], [], min(remaining, 0.25)
            )
            if ready:
                self._server.handle_request()

        params = self._received or {}
        if "error" in params:
            err = params["error"][0] if params["error"] else "access_denied"
            desc = (
                params.get("error_description", [""])[0]
                if params.get("error_description")
                else ""
            )
            raise OAuthCallbackError(err, desc)

        states = params.get("state", [])
        returned_state = states[0] if len(states) == 1 else ""
        if not returned_state or not hmac.compare_digest(
            returned_state.encode("utf-8"), expected_state.encode("utf-8")
        ):
            raise OAuthCallbackError(
                "state_mismatch",
                "Callback state parameter did not match the expected value.",
            )

        codes = params.get("code", [])
        code = codes[0] if len(codes) == 1 else ""
        if not code:
            raise OAuthCallbackError(
                "missing_code",
                "Callback did not include an authorization code.",
            )

        iss_values = params.get("iss", [])
        iss = iss_values[0] if len(iss_values) == 1 and iss_values[0] else None
        return CallbackResult(code=code, state=returned_state, iss=iss)

    def close(self) -> None:
        """Close the underlying listening socket."""
        self._server.server_close()

    def __enter__(self) -> "LoopbackCallbackServer":
        """Enter the context manager and return this server."""
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        """Close the listening socket on context exit."""
        self.close()
