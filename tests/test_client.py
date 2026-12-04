import time

import httpx
import pytest
import respx

from wlanpi_mcp.auth.token_context import current_token
from wlanpi_mcp.client.core_client import (
    CoreAPIError,
    CoreBadResponseError,
    CoreClient,
    CoreUnavailableError,
)
from wlanpi_mcp.oauth import CredentialStore, StoredCredentials


@respx.mock
async def test_get_passes_client_token_through(client, bearer_token):
    route = respx.get("https://localhost:31415/api/v1/system/device/info").mock(
        return_value=httpx.Response(200, json={"ok": True})
    )
    await client.get("/api/v1/system/device/info")
    assert route.called
    assert route.calls[0].request.headers["Authorization"] == f"Bearer {bearer_token}"
    assert "X-Wlanpi-Client" not in route.calls[0].request.headers


@respx.mock
async def test_raises_on_404(client):
    respx.get("https://localhost:31415/api/v1/not/found").mock(
        return_value=httpx.Response(404, json={"detail": "not found"})
    )
    with pytest.raises(httpx.HTTPStatusError):
        await client.get("/api/v1/not/found")


@respx.mock
async def test_401_propagates(client):
    # The client doesn't own the token, so an invalid/expired token is the
    # MCP client's problem — wlanpi-core's 401 must surface, not be retried.
    route = respx.get("https://localhost:31415/api/v1/system/device/info").mock(
        return_value=httpx.Response(401, json={"detail": "unauthorized"})
    )
    with pytest.raises(httpx.HTTPStatusError) as exc_info:
        await client.get("/api/v1/system/device/info")
    assert exc_info.value.response.status_code == 401
    assert route.call_count == 1


async def test_missing_token_raises(settings):
    client = CoreClient(settings)
    with pytest.raises(RuntimeError, match="No wlanpi-core token"):
        await client.get("/api/v1/system/device/info")


@respx.mock
async def test_stdio_fallback_uses_configured_token(settings):
    settings.WLANPI_CORE_TOKEN = "stdio.jwt.token"
    client = CoreClient(settings)
    route = respx.get("https://localhost:31415/api/v1/system/device/info").mock(
        return_value=httpx.Response(200, json={"ok": True})
    )
    await client.get("/api/v1/system/device/info")
    assert route.calls[0].request.headers["Authorization"] == "Bearer stdio.jwt.token"


@respx.mock
async def test_error_detail_passes_through_intact(client):
    # FastAPI detail may be a string or an object; keep objects as objects.
    detail = {"message": "An adapter command failed", "error": "-524"}
    respx.post("https://localhost:31415/api/v1/network/config/activate/lab").mock(
        return_value=httpx.Response(500, json={"detail": detail})
    )
    with pytest.raises(CoreAPIError) as exc_info:
        await client.post("/api/v1/network/config/activate/lab")
    assert exc_info.value.status_code == 500
    assert exc_info.value.detail == detail
    assert str(exc_info.value).startswith("wlanpi-core returned 500: {")


@respx.mock
async def test_redirect_raises_core_api_error(client):
    # Redirects are not followed, so a 3xx is an error like any other non-2xx.
    respx.get("https://localhost:31415/api/v1/network/config").mock(
        return_value=httpx.Response(
            307, headers={"Location": "/api/v1/network/config/"}
        )
    )
    with pytest.raises(CoreAPIError) as exc_info:
        await client.get("/api/v1/network/config")
    assert exc_info.value.status_code == 307


@respx.mock
async def test_plain_text_error_body_is_kept(client):
    respx.post("https://localhost:31415/api/v1/network/wlan/revert").mock(
        return_value=httpx.Response(500, text="Internal Server Error")
    )
    with pytest.raises(CoreAPIError) as exc_info:
        await client.post("/api/v1/network/wlan/revert")
    assert exc_info.value.detail == "Internal Server Error"


@respx.mock
async def test_get_bytes_returns_the_body_and_content_type(client, bearer_token):
    route = respx.get("https://localhost:31415/api/v1/profiler/files/x.pcap").mock(
        return_value=httpx.Response(
            200,
            content=b"\xd4\xc3\xb2\xa1",
            headers={"content-type": "application/vnd.tcpdump.pcap"},
        )
    )
    data, media = await client.get_bytes("/api/v1/profiler/files/x.pcap")
    assert data == b"\xd4\xc3\xb2\xa1"
    assert media == "application/vnd.tcpdump.pcap"
    assert route.calls[0].request.headers["Authorization"] == f"Bearer {bearer_token}"


@respx.mock
async def test_get_bytes_raises_core_api_error(client):
    respx.get("https://localhost:31415/api/v1/profiler/files/gone").mock(
        return_value=httpx.Response(404, text="Profiler file not found")
    )
    with pytest.raises(CoreAPIError) as exc:
        await client.get_bytes("/api/v1/profiler/files/gone")
    assert exc.value.status_code == 404
    assert exc.value.detail == "Profiler file not found"


@respx.mock
async def test_non_json_2xx_raises_bad_response_error(client):
    respx.get("https://localhost:31415/api/v1/x").mock(
        return_value=httpx.Response(
            200, text="<html>hi</html>", headers={"content-type": "text/html"}
        )
    )
    with pytest.raises(CoreBadResponseError, match="not JSON") as info:
        await client.get("/api/v1/x")
    assert isinstance(info.value, ValueError)


@respx.mock
async def test_read_timeout_says_core_did_not_answer(client):
    respx.get("https://localhost:31415/api/v1/x").mock(
        side_effect=httpx.ReadTimeout("")
    )
    with pytest.raises(CoreUnavailableError) as info:
        await client.get("/api/v1/x")
    assert "did not answer in time (ReadTimeout)" in str(info.value)
    assert isinstance(info.value, httpx.TransportError)


# --- MCP-4: stdio OAuth precedence and refresh -----------------------------

_STDIO_ISSUER = "https://localhost"
_STDIO_METADATA_URL = f"{_STDIO_ISSUER}/.well-known/oauth-authorization-server"
_STDIO_TOKEN_URL = f"{_STDIO_ISSUER}/oauth/token"
_STDIO_METADATA = {
    "issuer": _STDIO_ISSUER,
    "authorization_endpoint": f"{_STDIO_ISSUER}/oauth/authorize",
    "token_endpoint": _STDIO_TOKEN_URL,
    "code_challenge_methods_supported": ["S256"],
}


@respx.mock
async def test_token_precedence_contextvar_over_oauth_over_static(settings, tmp_path):
    store = CredentialStore(tmp_path / "credentials.json")
    store.save(
        StoredCredentials(
            issuer=_STDIO_ISSUER,
            access_token="oauth.access.token",
            refresh_token="oauth.refresh.1",
            expires_at=time.time() + 3600,
        )
    )
    settings.WLANPI_CORE_TOKEN = "static.env.token"
    core = CoreClient(settings, credential_store=store)
    route = respx.get("https://localhost:31415/api/v1/system/device/info").mock(
        return_value=httpx.Response(200, json={"ok": True})
    )

    # Stdio mode: stored OAuth beats WLANPI_CORE_TOKEN.
    await core.get("/api/v1/system/device/info")
    assert (
        route.calls[0].request.headers["Authorization"] == "Bearer oauth.access.token"
    )

    # HTTP mode: request contextvar beats stored OAuth.
    tok = current_token.set("http.context.token")
    try:
        await core.get("/api/v1/system/device/info")
    finally:
        current_token.reset(tok)
    assert (
        route.calls[1].request.headers["Authorization"] == "Bearer http.context.token"
    )


@respx.mock
async def test_http_mode_never_retries_on_401_even_with_stored_oauth(
    settings, tmp_path
):
    store = CredentialStore(tmp_path / "credentials.json")
    store.save(
        StoredCredentials(
            issuer=_STDIO_ISSUER,
            access_token="oauth.access.token",
            refresh_token="oauth.refresh.1",
            expires_at=time.time() + 3600,
        )
    )
    core = CoreClient(settings, credential_store=store)
    api_route = respx.get("https://localhost:31415/api/v1/system/device/info").mock(
        return_value=httpx.Response(401, json={"detail": "revoked"})
    )
    token_route = respx.post(_STDIO_TOKEN_URL).mock(
        return_value=httpx.Response(200, json={})
    )

    tok = current_token.set("http.revoked.token")
    try:
        with pytest.raises(CoreAPIError) as exc_info:
            await core.get("/api/v1/system/device/info")
    finally:
        current_token.reset(tok)

    assert exc_info.value.status_code == 401
    assert api_route.call_count == 1
    assert token_route.call_count == 0


@respx.mock
async def test_stdio_proactive_refresh_when_under_60s_remaining(settings, tmp_path):
    store = CredentialStore(tmp_path / "credentials.json")
    store.save(
        StoredCredentials(
            issuer=_STDIO_ISSUER,
            access_token="expiring.access.token",
            refresh_token="refresh.1",
            expires_at=time.time() + 30,
        )
    )
    core = CoreClient(settings, credential_store=store)
    respx.get(_STDIO_METADATA_URL).mock(
        return_value=httpx.Response(200, json=_STDIO_METADATA)
    )
    token_route = respx.post(_STDIO_TOKEN_URL).mock(
        return_value=httpx.Response(
            200,
            json={
                "access_token": "fresh.access.token",
                "refresh_token": "refresh.2",
                "expires_in": 3600,
            },
        )
    )
    api_route = respx.get("https://localhost:31415/api/v1/system/device/info").mock(
        return_value=httpx.Response(200, json={"ok": True})
    )

    result = await core.get("/api/v1/system/device/info")
    assert result == {"ok": True}
    assert token_route.call_count == 1
    assert api_route.call_count == 1
    assert (
        api_route.calls[0].request.headers["Authorization"]
        == "Bearer fresh.access.token"
    )
    assert store.load(_STDIO_ISSUER).refresh_token == "refresh.2"


@respx.mock
async def test_stdio_refresh_on_401_retries_exactly_once(settings, tmp_path):
    store = CredentialStore(tmp_path / "credentials.json")
    store.save(
        StoredCredentials(
            issuer=_STDIO_ISSUER,
            access_token="stale.access.token",
            refresh_token="refresh.1",
            expires_at=time.time() + 3600,
        )
    )
    core = CoreClient(settings, credential_store=store)
    respx.get(_STDIO_METADATA_URL).mock(
        return_value=httpx.Response(200, json=_STDIO_METADATA)
    )
    token_route = respx.post(_STDIO_TOKEN_URL).mock(
        return_value=httpx.Response(
            200,
            json={
                "access_token": "refreshed.access.token",
                "refresh_token": "refresh.2",
                "expires_in": 3600,
            },
        )
    )
    api_route = respx.get("https://localhost:31415/api/v1/system/device/info").mock(
        side_effect=[
            httpx.Response(401, json={"detail": "expired"}),
            httpx.Response(200, json={"ok": True}),
        ]
    )

    result = await core.get("/api/v1/system/device/info")
    assert result == {"ok": True}
    assert token_route.call_count == 1
    assert api_route.call_count == 2
    assert (
        api_route.calls[0].request.headers["Authorization"]
        == "Bearer stale.access.token"
    )
    assert (
        api_route.calls[1].request.headers["Authorization"]
        == "Bearer refreshed.access.token"
    )


@respx.mock
async def test_stdio_refresh_on_401_does_not_loop_if_retry_also_401(settings, tmp_path):
    store = CredentialStore(tmp_path / "credentials.json")
    store.save(
        StoredCredentials(
            issuer=_STDIO_ISSUER,
            access_token="stale.access.token",
            refresh_token="refresh.1",
            expires_at=time.time() + 3600,
        )
    )
    core = CoreClient(settings, credential_store=store)
    respx.get(_STDIO_METADATA_URL).mock(
        return_value=httpx.Response(200, json=_STDIO_METADATA)
    )
    token_route = respx.post(_STDIO_TOKEN_URL).mock(
        return_value=httpx.Response(
            200,
            json={
                "access_token": "still.bad.token",
                "refresh_token": "refresh.2",
                "expires_in": 3600,
            },
        )
    )
    api_route = respx.get("https://localhost:31415/api/v1/system/device/info").mock(
        return_value=httpx.Response(401, json={"detail": "unauthorized"})
    )

    with pytest.raises(CoreAPIError) as exc_info:
        await core.get("/api/v1/system/device/info")
    assert exc_info.value.status_code == 401
    assert token_route.call_count == 1
    assert api_route.call_count == 2
