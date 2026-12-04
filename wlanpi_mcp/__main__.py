"""Command-line entry point for the WLAN Pi MCP server and OAuth CLI."""

import argparse
import asyncio
import base64
import json
import logging
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urlsplit

from mcp.server.mcpserver import MCPServer

from wlanpi_mcp.client.core_client import init_client
from wlanpi_mcp.config import Settings, get_settings
from wlanpi_mcp.oauth import (
    CredentialStore,
    OAuthError,
    StoredCredentials,
    revoke_credentials,
)
from wlanpi_mcp.oauth import (
    login as oauth_login,
)


def _configure_logging(level: str) -> None:
    logging.basicConfig(
        level=getattr(logging, level.upper(), logging.INFO),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        stream=sys.stderr,
    )


def _default_issuer(settings: Settings) -> str:
    parsed = urlsplit(settings.WLANPI_CORE_URL)
    host = parsed.hostname or "localhost"
    host_part = f"[{host}]" if ":" in host else host
    return f"https://{host_part}"


def _core_resource_for(issuer: str) -> str:
    parsed = urlsplit(issuer.strip().rstrip("/"))
    host = parsed.hostname or "localhost"
    host_part = f"[{host}]" if ":" in host else host
    return f"https://{host_part}:31415"


def _resolve_ca_bundle(ca_arg: str | None, settings: Settings) -> str | None:
    if ca_arg:
        return ca_arg
    if settings.WLANPI_CORE_CA and Path(settings.WLANPI_CORE_CA).is_file():
        return settings.WLANPI_CORE_CA
    return None


def _jwt_username(access_token: str) -> str:
    """Best-effort extract ``usr`` claim from a JWT payload for status display."""
    parts = access_token.split(".")
    if len(parts) != 3:
        return "unknown"
    payload_b64 = parts[1] + "=" * (-len(parts[1]) % 4)
    try:
        payload = json.loads(base64.urlsafe_b64decode(payload_b64).decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return "unknown"
    if isinstance(payload, dict) and isinstance(payload.get("usr"), str):
        return payload["usr"]
    return "unknown"


def _format_expiry(expires_at: float) -> str:
    dt = datetime.fromtimestamp(expires_at, tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    state = "expired" if time.time() >= expires_at else "valid"
    return f"{dt} ({state})"


def build_parser() -> argparse.ArgumentParser:
    """Build the CLI argument parser for the server and OAuth subcommands."""
    parser = argparse.ArgumentParser(
        prog="wlanpi-mcp",
        description="WLAN Pi MCP server",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    parser.add_argument(
        "--transport",
        choices=["stdio", "streamable-http"],
        default="stdio",
        help=(
            "MCP transport: stdio (for direct client invocation) or "
            "streamable-http (HTTP daemon mode, stateless, on /mcp)"
        ),
    )
    parser.add_argument(
        "--host",
        default=None,
        help="Bind host for the HTTP transport (overrides config)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=None,
        help="Bind port for the HTTP transport (overrides config)",
    )

    subparsers = parser.add_subparsers(dest="command")

    login_parser = subparsers.add_parser(
        "login",
        help="Authenticate with a WLAN Pi via OAuth 2.1 and store credentials",
    )
    login_parser.add_argument(
        "--core",
        default=None,
        help="WLAN Pi authorization server URL (for example https://wlanpi-xxx.local)",
    )
    login_parser.add_argument(
        "--ca",
        default=None,
        help="Path to the WLAN Pi TLS CA certificate bundle",
    )

    logout_parser = subparsers.add_parser(
        "logout",
        help="Revoke stored OAuth credentials and remove them from disk",
    )
    logout_parser.add_argument(
        "--core",
        default=None,
        help="WLAN Pi authorization server URL to log out from",
    )
    logout_parser.add_argument(
        "--ca",
        default=None,
        help="Path to the WLAN Pi TLS CA certificate bundle",
    )

    status_parser = subparsers.add_parser(
        "status",
        help="Show stored OAuth login status without printing token material",
    )
    status_parser.add_argument(
        "--core",
        default=None,
        help="Filter status to a specific WLAN Pi authorization server URL",
    )

    return parser


def _run_login(
    args: argparse.Namespace,
    settings: Settings,
    store: CredentialStore,
) -> int:
    issuer = (args.core or _default_issuer(settings)).strip().rstrip("/")
    ca_bundle = _resolve_ca_bundle(args.ca, settings)
    try:
        creds = asyncio.run(
            oauth_login(
                issuer,
                store=store,
                resource=_core_resource_for(issuer),
                ca_bundle=ca_bundle,
            )
        )
    except OAuthError as exc:
        print(f"Login failed: {exc}", file=sys.stderr)
        return 1
    print(f"Logged in to {creds.issuer}")
    print(f"Credentials stored in {store.path}")
    return 0


def _run_logout(
    args: argparse.Namespace,
    settings: Settings,
    store: CredentialStore,
) -> int:
    issuer = args.core.strip().rstrip("/") if args.core else None
    if issuer is None:
        all_creds = store.load_all()
        if len(all_creds) == 1:
            issuer = next(iter(all_creds))
        else:
            issuer = _default_issuer(settings)
    ca_bundle = _resolve_ca_bundle(args.ca, settings)
    removed = asyncio.run(revoke_credentials(issuer, store=store, ca_bundle=ca_bundle))
    if removed:
        print(f"Logged out from {issuer}")
    else:
        print(f"No stored credentials for {issuer}")
    return 0


def _print_status_entry(creds: StoredCredentials) -> None:
    print(f"Issuer:   {creds.issuer}")
    print(f"User:     {_jwt_username(creds.access_token)}")
    print(f"Client:   {creds.client_id}")
    print(f"Scope:    {creds.scope}")
    print(f"Expires:  {_format_expiry(creds.expires_at)}")


def _run_status(args: argparse.Namespace, store: CredentialStore) -> int:
    if args.core:
        issuer = args.core.strip().rstrip("/")
        creds = store.load(issuer)
        if creds is None:
            print(f"Not logged in to {issuer}")
            return 1
        _print_status_entry(creds)
        return 0

    all_creds = store.load_all()
    if not all_creds:
        print("Not logged in.")
        return 1
    for idx, creds in enumerate(all_creds.values()):
        if idx > 0:
            print()
        _print_status_entry(creds)
    return 0


def main(argv: list[str] | None = None) -> None:
    """Run the WLAN Pi MCP server or an OAuth CLI subcommand."""
    parser = build_parser()
    args = parser.parse_args(argv)

    settings = get_settings()
    store = CredentialStore()

    if args.command == "login":
        code = _run_login(args, settings, store)
        if code != 0:
            raise SystemExit(code)
        return
    if args.command == "logout":
        code = _run_logout(args, settings, store)
        if code != 0:
            raise SystemExit(code)
        return
    if args.command == "status":
        code = _run_status(args, store)
        if code != 0:
            raise SystemExit(code)
        return

    _configure_logging(settings.LOG_LEVEL)
    client = init_client(settings)

    host = args.host or settings.WLANPI_MCP_HOST
    port = args.port or settings.WLANPI_MCP_PORT

    from wlanpi_mcp.server import create_server

    mcp = create_server(client)

    if args.transport == "stdio":
        mcp.run(transport="stdio")
    else:
        _run_http(mcp, settings, host, port)


def _run_http(mcp: MCPServer, settings: Settings, host: str, port: int) -> None:
    import uvicorn

    from wlanpi_mcp.middleware.bearer_token import BearerTokenMiddleware
    from wlanpi_mcp.server import create_http_app

    # create_http_app() builds the Starlette ASGI app for streamable HTTP;
    # its lifespan runs the session manager, which uvicorn drives. Every
    # request must present a wlanpi-core JWT, which is passed through to
    # wlanpi-core on API calls (validated there, not here).
    http_app = create_http_app(mcp, settings=settings)
    http_app.add_middleware(BearerTokenMiddleware, settings=settings)

    uvicorn.run(
        http_app,
        host=host,
        port=port,
        log_level=settings.LOG_LEVEL.lower(),
    )


if __name__ == "__main__":
    main()
