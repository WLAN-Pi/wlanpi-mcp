"""Tests for the hand-rolled OAuth 2.1 client package (MCP-2)."""

from __future__ import annotations

import os
import stat
import tempfile
import threading
import time
import urllib.request
import webbrowser
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlsplit

import httpx
import pytest
import respx

from wlanpi_mcp.oauth import (
    DEFAULT_CLIENT_ID,
    AuthorizationServerMetadata,
    CredentialStore,
    LoopbackCallbackServer,
    OAuthCallbackError,
    OAuthDiscoveryError,
    OAuthInvalidGrantError,
    OAuthTokenError,
    StoredCredentials,
    compute_code_challenge,
    default_credentials_path,
    discover_metadata,
    generate_pkce_pair,
    login,
    refresh_credentials,
    revoke_credentials,
)
from wlanpi_mcp.oauth import client as oauth_client

ISSUER = "https://wlanpi-9be.local"
METADATA_URL = f"{ISSUER}/.well-known/oauth-authorization-server"
AUTHORIZE_URL = f"{ISSUER}/oauth/authorize"
TOKEN_URL = f"{ISSUER}/oauth/token"
REVOKE_URL = f"{ISSUER}/oauth/revoke"

METADATA_DOC = {
    "issuer": ISSUER,
    "authorization_endpoint": AUTHORIZE_URL,
    "token_endpoint": TOKEN_URL,
    "revocation_endpoint": REVOKE_URL,
    "code_challenge_methods_supported": ["S256"],
    "grant_types_supported": ["authorization_code", "refresh_token"],
    "response_types_supported": ["code"],
    "token_endpoint_auth_methods_supported": ["none"],
    "scopes_supported": ["wlanpi"],
}


class TestPkce:
    def test_rfc7636_appendix_b_vector(self) -> None:
        # RFC 7636 Appendix B test vector.
        verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
        expected = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        assert compute_code_challenge(verifier) == expected

    def test_generate_pkce_pair_consistency(self) -> None:
        verifier, challenge = generate_pkce_pair()
        assert 43 <= len(verifier) <= 128
        assert compute_code_challenge(verifier) == challenge


class TestDiscovery:
    @respx.mock
    async def test_discover_metadata_success(self) -> None:
        respx.get(METADATA_URL).mock(
            return_value=httpx.Response(200, json=METADATA_DOC)
        )
        meta = await discover_metadata(f"{ISSUER}/")
        assert meta == AuthorizationServerMetadata(
            issuer=ISSUER,
            authorization_endpoint=AUTHORIZE_URL,
            token_endpoint=TOKEN_URL,
            revocation_endpoint=REVOKE_URL,
            registration_endpoint=None,
            code_challenge_methods_supported=("S256",),
        )

    @respx.mock
    async def test_discover_metadata_rejects_issuer_mismatch(self) -> None:
        bad = {**METADATA_DOC, "issuer": "https://evil.local"}
        respx.get(METADATA_URL).mock(return_value=httpx.Response(200, json=bad))
        with pytest.raises(OAuthDiscoveryError, match="issuer_mismatch"):
            await discover_metadata(ISSUER)

    @respx.mock
    async def test_discover_metadata_rejects_missing_s256(self) -> None:
        bad = {**METADATA_DOC, "code_challenge_methods_supported": ["plain"]}
        respx.get(METADATA_URL).mock(return_value=httpx.Response(200, json=bad))
        with pytest.raises(OAuthDiscoveryError, match="unsupported_pkce"):
            await discover_metadata(ISSUER)

    async def test_discover_metadata_rejects_missing_ca_bundle(
        self, tmp_path: Path
    ) -> None:
        with pytest.raises(OAuthDiscoveryError, match="invalid_ca_bundle"):
            await discover_metadata(ISSUER, ca_bundle=tmp_path / "missing.crt")


class TestLoopbackCallbackServer:
    def _send_get(self, url: str) -> int:
        try:
            with urllib.request.urlopen(url, timeout=2) as resp:
                return int(resp.status)
        except urllib.error.HTTPError as exc:
            return int(exc.code)

    def test_accepts_valid_callback_and_ignores_favicon(self) -> None:
        with LoopbackCallbackServer() as server:
            assert server.redirect_uri == f"http://127.0.0.1:{server.port}/callback"

            def trigger() -> None:
                self._send_get(f"http://127.0.0.1:{server.port}/favicon.ico")
                status = self._send_get(
                    f"{server.redirect_uri}?code=auth-code-1&state=expected-state&iss={ISSUER}"
                )
                assert status == 200

            thread = threading.Thread(target=trigger, daemon=True)
            thread.start()
            result = server.wait_for_callback("expected-state", timeout=5.0)
            thread.join(timeout=2.0)

        assert result.code == "auth-code-1"
        assert result.state == "expected-state"
        assert result.iss == ISSUER

    def test_rejects_state_mismatch(self) -> None:
        with LoopbackCallbackServer() as server:
            thread = threading.Thread(
                target=self._send_get,
                args=(f"{server.redirect_uri}?code=auth-code-1&state=wrong-state",),
                daemon=True,
            )
            thread.start()
            with pytest.raises(OAuthCallbackError) as exc_info:
                server.wait_for_callback("expected-state", timeout=5.0)
            thread.join(timeout=2.0)

        assert exc_info.value.error == "state_mismatch"

    def test_rejects_error_callback(self) -> None:
        with LoopbackCallbackServer() as server:
            thread = threading.Thread(
                target=self._send_get,
                args=(f"{server.redirect_uri}?error=access_denied&state=s",),
                daemon=True,
            )
            thread.start()
            with pytest.raises(OAuthCallbackError) as exc_info:
                server.wait_for_callback("s", timeout=5.0)
            thread.join(timeout=2.0)

        assert exc_info.value.error == "access_denied"

    def test_timeout_raises_callback_error(self) -> None:
        with LoopbackCallbackServer() as server:
            with pytest.raises(OAuthCallbackError) as exc_info:
                server.wait_for_callback("expected-state", timeout=0.05)
        assert exc_info.value.error == "timeout"


class TestCredentialStore:
    def test_xdg_config_home_default_path(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
        assert (
            default_credentials_path() == tmp_path / "wlanpi-mcp" / "credentials.json"
        )

    def test_directory_0700_and_file_0600_with_no_wider_window(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        cred_path = tmp_path / "xdg" / "wlanpi-mcp" / "credentials.json"
        store = CredentialStore(cred_path)

        mkstemp_calls: list[str] = []
        observed_tmp_modes: list[int] = []
        real_mkstemp = tempfile.mkstemp
        real_replace = os.replace

        def spy_mkstemp(*args, **kwargs):
            fd, name = real_mkstemp(*args, **kwargs)
            mkstemp_calls.append(name)
            observed_tmp_modes.append(stat.S_IMODE(os.fstat(fd).st_mode))
            return fd, name

        def spy_replace(src, dst):
            # Verify temp file permissions immediately before atomic rename.
            observed_tmp_modes.append(stat.S_IMODE(os.stat(src).st_mode))
            return real_replace(src, dst)

        monkeypatch.setattr(tempfile, "mkstemp", spy_mkstemp)
        monkeypatch.setattr(os, "replace", spy_replace)

        creds = StoredCredentials(
            issuer=ISSUER,
            access_token="at-1",
            refresh_token="rt-1",
            expires_at=time.time() + 3600,
        )
        store.save(creds)

        assert len(mkstemp_calls) == 1
        assert observed_tmp_modes == [0o600, 0o600]
        assert stat.S_IMODE(cred_path.parent.stat().st_mode) == 0o700
        assert stat.S_IMODE(cred_path.stat().st_mode) == 0o600
        assert store.load(ISSUER) == creds

    def test_per_issuer_storage_and_delete(self, tmp_path: Path) -> None:
        store = CredentialStore(tmp_path / "credentials.json")
        c1 = StoredCredentials(
            issuer="https://pi-1.local",
            access_token="at-1",
            refresh_token="rt-1",
            expires_at=2000.0,
        )
        c2 = StoredCredentials(
            issuer="https://pi-2.local",
            access_token="at-2",
            refresh_token="rt-2",
            expires_at=3000.0,
        )
        store.save(c1)
        store.save(c2)
        assert store.load("https://pi-1.local/") == c1
        assert store.load("https://pi-2.local") == c2

        assert store.delete("https://pi-1.local") is True
        assert store.load("https://pi-1.local") is None
        assert store.load("https://pi-2.local") == c2
        assert store.path.exists()

        assert store.delete("https://pi-2.local") is True
        assert not store.path.exists()
        assert store.delete("https://pi-2.local") is False


class TestLoginRefreshRevoke:
    @respx.mock
    async def test_login_end_to_end_persists_credentials(self, tmp_path: Path) -> None:
        respx.get(METADATA_URL).mock(
            return_value=httpx.Response(200, json=METADATA_DOC)
        )
        token_route = respx.post(TOKEN_URL).mock(
            return_value=httpx.Response(
                200,
                json={
                    "access_token": "jwt-access-1",
                    "refresh_token": "refresh-1",
                    "token_type": "Bearer",
                    "expires_in": 3600,
                    "scope": "wlanpi",
                },
            )
        )
        store = CredentialStore(tmp_path / "wlanpi-mcp" / "credentials.json")
        captured_auth_urls: list[str] = []

        def fake_browser(auth_url: str) -> None:
            captured_auth_urls.append(auth_url)
            query = parse_qs(urlsplit(auth_url).query)
            redirect_uri = query["redirect_uri"][0]
            state = query["state"][0]
            cb = f"{redirect_uri}?{urlencode({'code': 'code-xyz', 'state': state, 'iss': ISSUER})}"
            threading.Thread(
                target=lambda: urllib.request.urlopen(cb, timeout=2).read(),
                daemon=True,
            ).start()

        creds = await login(
            ISSUER,
            store=store,
            resource=f"{ISSUER}:31415",
            open_browser=fake_browser,
            timeout=5.0,
        )

        assert creds.access_token == "jwt-access-1"
        assert creds.refresh_token == "refresh-1"
        assert creds.client_id == DEFAULT_CLIENT_ID
        assert store.load(ISSUER) == creds

        auth_query = parse_qs(urlsplit(captured_auth_urls[0]).query)
        assert auth_query["client_id"] == [DEFAULT_CLIENT_ID]
        assert auth_query["code_challenge_method"] == ["S256"]
        assert auth_query["resource"] == [f"{ISSUER}:31415"]

        assert token_route.call_count == 1
        token_form = parse_qs(token_route.calls[0].request.content.decode("utf-8"))
        assert token_form["grant_type"] == ["authorization_code"]
        assert token_form["code"] == ["code-xyz"]
        assert token_form["client_id"] == [DEFAULT_CLIENT_ID]
        assert (
            compute_code_challenge(token_form["code_verifier"][0])
            == (auth_query["code_challenge"][0])
        )

    @respx.mock
    async def test_refresh_persists_rotated_refresh_token(self, tmp_path: Path) -> None:
        respx.get(METADATA_URL).mock(
            return_value=httpx.Response(200, json=METADATA_DOC)
        )
        token_route = respx.post(TOKEN_URL).mock(
            return_value=httpx.Response(
                200,
                json={
                    "access_token": "jwt-access-2",
                    "refresh_token": "refresh-rotated-2",
                    "token_type": "Bearer",
                    "expires_in": 3600,
                    "scope": "wlanpi",
                },
            )
        )
        store = CredentialStore(tmp_path / "credentials.json")
        store.save(
            StoredCredentials(
                issuer=ISSUER,
                access_token="jwt-access-1",
                refresh_token="refresh-1",
                expires_at=time.time() - 10,
            )
        )

        updated = await refresh_credentials(ISSUER, store=store)
        assert updated.access_token == "jwt-access-2"
        assert updated.refresh_token == "refresh-rotated-2"
        assert store.load(ISSUER) == updated

        form = parse_qs(token_route.calls[0].request.content.decode("utf-8"))
        assert form["grant_type"] == ["refresh_token"]
        assert form["refresh_token"] == ["refresh-1"]
        assert form["client_id"] == [DEFAULT_CLIENT_ID]

    @respx.mock
    async def test_refresh_invalid_grant_clears_credentials(
        self, tmp_path: Path
    ) -> None:
        respx.get(METADATA_URL).mock(
            return_value=httpx.Response(200, json=METADATA_DOC)
        )
        respx.post(TOKEN_URL).mock(
            return_value=httpx.Response(
                400,
                json={
                    "error": "invalid_grant",
                    "error_description": "Refresh token revoked",
                },
            )
        )
        store = CredentialStore(tmp_path / "credentials.json")
        store.save(
            StoredCredentials(
                issuer=ISSUER,
                access_token="at-old",
                refresh_token="rt-revoked",
                expires_at=time.time() - 10,
            )
        )
        other = StoredCredentials(
            issuer="https://other-pi.local",
            access_token="at-other",
            refresh_token="rt-other",
            expires_at=time.time() + 3600,
        )
        store.save(other)

        with pytest.raises(OAuthInvalidGrantError) as exc_info:
            await refresh_credentials(ISSUER, store=store)
        assert exc_info.value.error == "invalid_grant"
        assert store.load(ISSUER) is None
        assert store.load("https://other-pi.local") == other

    @respx.mock
    async def test_refresh_503_preserves_credentials(self, tmp_path: Path) -> None:
        respx.get(METADATA_URL).mock(
            return_value=httpx.Response(200, json=METADATA_DOC)
        )
        respx.post(TOKEN_URL).mock(
            return_value=httpx.Response(
                503,
                json={
                    "error": "temporarily_unavailable",
                    "error_description": "Clock not set after reboot",
                },
            )
        )
        store = CredentialStore(tmp_path / "credentials.json")
        original = StoredCredentials(
            issuer=ISSUER,
            access_token="at-1",
            refresh_token="rt-1",
            expires_at=time.time() - 10,
        )
        store.save(original)

        with pytest.raises(OAuthTokenError) as exc_info:
            await refresh_credentials(ISSUER, store=store)
        assert exc_info.value.status_code == 503
        assert store.load(ISSUER) == original

    @respx.mock
    async def test_revoke_calls_endpoint_and_deletes_credentials(
        self, tmp_path: Path
    ) -> None:
        respx.get(METADATA_URL).mock(
            return_value=httpx.Response(200, json=METADATA_DOC)
        )
        revoke_route = respx.post(REVOKE_URL).mock(return_value=httpx.Response(200))
        store = CredentialStore(tmp_path / "credentials.json")
        store.save(
            StoredCredentials(
                issuer=ISSUER,
                access_token="at-1",
                refresh_token="rt-1",
                expires_at=time.time() + 3600,
            )
        )

        removed = await revoke_credentials(ISSUER, store=store)
        assert removed is True
        assert store.load(ISSUER) is None
        assert revoke_route.call_count == 1
        form = parse_qs(revoke_route.calls[0].request.content.decode("utf-8"))
        assert form["token"] == ["rt-1"]
        assert form["client_id"] == [DEFAULT_CLIENT_ID]

    @respx.mock
    async def test_login_prints_auth_url_when_headless_without_browser(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        respx.get(METADATA_URL).mock(
            return_value=httpx.Response(200, json=METADATA_DOC)
        )
        monkeypatch.setattr(oauth_client.sys, "platform", "linux")
        monkeypatch.delenv("BROWSER", raising=False)
        monkeypatch.delenv("DISPLAY", raising=False)
        monkeypatch.delenv("WAYLAND_DISPLAY", raising=False)

        webbrowser_calls: list[str] = []

        def unexpected_open(url: str) -> bool:
            webbrowser_calls.append(url)
            return True

        monkeypatch.setattr(oauth_client.webbrowser, "open", unexpected_open)
        store = CredentialStore(tmp_path / "credentials.json")

        with pytest.raises(OAuthCallbackError) as exc_info:
            await login(ISSUER, store=store, resource=f"{ISSUER}:31415", timeout=0.05)

        assert exc_info.value.error == "timeout"
        assert webbrowser_calls == []
        out = capsys.readouterr().out
        assert AUTHORIZE_URL in out
        assert f"client_id={DEFAULT_CLIENT_ID}" in out
        assert "code_challenge_method=S256" in out

    @respx.mock
    @pytest.mark.parametrize("failure_mode", ["returns_false", "raises_error"])
    async def test_login_prints_auth_url_when_webbrowser_open_fails(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
        failure_mode: str,
    ) -> None:
        respx.get(METADATA_URL).mock(
            return_value=httpx.Response(200, json=METADATA_DOC)
        )
        monkeypatch.setattr(oauth_client.sys, "platform", "linux")
        monkeypatch.setenv("DISPLAY", ":0")

        attempted: list[str] = []

        def failing_open(url: str) -> bool:
            attempted.append(url)
            if failure_mode == "raises_error":
                raise webbrowser.Error("no runnable browser")
            return False

        monkeypatch.setattr(oauth_client.webbrowser, "open", failing_open)
        store = CredentialStore(tmp_path / "credentials.json")

        with pytest.raises(OAuthCallbackError) as exc_info:
            await login(ISSUER, store=store, timeout=0.05)

        assert exc_info.value.error == "timeout"
        assert len(attempted) == 1
        out = capsys.readouterr().out
        assert attempted[0] in out
