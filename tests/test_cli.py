"""Tests for wlanpi-mcp CLI subcommands: login, logout, status (MCP-3)."""

from __future__ import annotations

import base64
import json
import time
from pathlib import Path
from urllib.parse import parse_qs

import httpx
import pytest
import respx

from wlanpi_mcp import __main__ as cli_main
from wlanpi_mcp.config import Settings
from wlanpi_mcp.oauth import CredentialStore, StoredCredentials

ISSUER = "https://wlanpi-9be.local"
METADATA_URL = f"{ISSUER}/.well-known/oauth-authorization-server"
REVOKE_URL = f"{ISSUER}/oauth/revoke"
METADATA_DOC = {
    "issuer": ISSUER,
    "authorization_endpoint": f"{ISSUER}/oauth/authorize",
    "token_endpoint": f"{ISSUER}/oauth/token",
    "revocation_endpoint": REVOKE_URL,
    "code_challenge_methods_supported": ["S256"],
}


def _fake_jwt(payload: dict[str, object]) -> str:
    header = base64.urlsafe_b64encode(b'{"alg":"HS256"}').rstrip(b"=").decode("ascii")
    body = (
        base64.urlsafe_b64encode(json.dumps(payload).encode("utf-8"))
        .rstrip(b"=")
        .decode("ascii")
    )
    return f"{header}.{body}.signature-secret-xyz"


def test_argument_parsing_server_and_subcommands() -> None:
    parser = cli_main.build_parser()

    default_args = parser.parse_args([])
    assert default_args.command is None
    assert default_args.transport == "stdio"

    http_args = parser.parse_args(["--transport", "streamable-http", "--port", "9000"])
    assert http_args.command is None
    assert http_args.transport == "streamable-http"
    assert http_args.port == 9000

    login_args = parser.parse_args(["login", "--core", ISSUER, "--ca", "/tmp/ca.crt"])
    assert login_args.command == "login"
    assert login_args.core == ISSUER
    assert login_args.ca == "/tmp/ca.crt"

    logout_args = parser.parse_args(["logout", "--core", ISSUER])
    assert logout_args.command == "logout"
    assert logout_args.core == ISSUER

    status_args = parser.parse_args(["status"])
    assert status_args.command == "status"
    assert status_args.core is None


def test_login_subcommand_runs_oauth_and_never_prints_tokens(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    monkeypatch.setattr(cli_main, "get_settings", lambda: Settings(_env_file=None))

    secret_at = "super-secret-access-token"
    secret_rt = "super-secret-refresh-token"
    seen: dict[str, object] = {}

    async def fake_login(
        issuer: str,
        *,
        store: CredentialStore,
        resource: str | None = None,
        ca_bundle: str | None = None,
    ) -> StoredCredentials:
        seen["issuer"] = issuer
        seen["resource"] = resource
        seen["ca_bundle"] = ca_bundle
        creds = StoredCredentials(
            issuer=issuer,
            access_token=secret_at,
            refresh_token=secret_rt,
            expires_at=time.time() + 3600,
        )
        store.save(creds)
        return creds

    monkeypatch.setattr(cli_main, "oauth_login", fake_login)
    ca_file = tmp_path / "ca.crt"
    ca_file.write_text("dummy")

    cli_main.main(["login", "--core", ISSUER, "--ca", str(ca_file)])
    out = capsys.readouterr().out

    assert seen["issuer"] == ISSUER
    assert seen["resource"] == f"{ISSUER}:31415"
    assert seen["ca_bundle"] == str(ca_file)
    assert ISSUER in out
    assert "credentials.json" in out
    assert secret_at not in out
    assert secret_rt not in out


@respx.mock
def test_logout_revokes_then_deletes_credentials(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    monkeypatch.setattr(
        cli_main, "get_settings", lambda: Settings(_env_file=None, WLANPI_CORE_CA="")
    )
    store = CredentialStore()
    store.save(
        StoredCredentials(
            issuer=ISSUER,
            access_token="at-secret",
            refresh_token="rt-to-revoke",
            expires_at=time.time() + 3600,
        )
    )

    respx.get(METADATA_URL).mock(return_value=httpx.Response(200, json=METADATA_DOC))
    revoke_route = respx.post(REVOKE_URL).mock(return_value=httpx.Response(200))

    cli_main.main(["logout"])
    out = capsys.readouterr().out

    assert revoke_route.call_count == 1
    form = parse_qs(revoke_route.calls[0].request.content.decode("utf-8"))
    assert form["token"] == ["rt-to-revoke"]
    assert store.load(ISSUER) is None
    assert not store.path.exists()
    assert f"Logged out from {ISSUER}" in out
    assert "rt-to-revoke" not in out


def test_status_displays_metadata_and_redacts_tokens(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    monkeypatch.setattr(cli_main, "get_settings", lambda: Settings(_env_file=None))

    token = _fake_jwt({"usr": "wlanpi", "sub": "wlanpi-9be"})
    refresh = "refresh-secret-value-999"
    CredentialStore().save(
        StoredCredentials(
            issuer=ISSUER,
            access_token=token,
            refresh_token=refresh,
            expires_at=time.time() + 1800,
        )
    )

    cli_main.main(["status"])
    out = capsys.readouterr().out

    assert ISSUER in out
    assert "wlanpi" in out
    assert "valid" in out
    assert token not in out
    assert "signature-secret-xyz" not in out
    assert refresh not in out


def test_status_exits_nonzero_when_not_logged_in(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    monkeypatch.setattr(cli_main, "get_settings", lambda: Settings(_env_file=None))
    with pytest.raises(SystemExit) as exc_info:
        cli_main.main(["status"])
    assert exc_info.value.code == 1
