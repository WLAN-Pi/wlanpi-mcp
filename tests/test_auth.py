import hashlib

import httpx
import pytest
from starlette.applications import Starlette
from starlette.responses import JSONResponse
from starlette.routing import Route

from wlanpi_mcp.auth.token_context import current_request, current_token, get_token
from wlanpi_mcp.config import Settings
from wlanpi_mcp.download_links import request_base_url
from wlanpi_mcp.middleware.bearer_token import (
    PUBLIC_METADATA_PATHS,
    BearerTokenMiddleware,
)


async def _echo_token(request):
    # Reports what the downstream app sees in the token contextvar and the
    # principal the middleware published for the connection.
    user = request.scope.get("user")
    return JSONResponse(
        {
            "token": get_token(),
            "client_id": getattr(user, "username", None),
        }
    )


def _test_settings(**overrides) -> Settings:
    return Settings(
        _env_file=None,
        WLANPI_OAUTH_ISSUER="https://wlanpi-9be.local",
        WLANPI_MCP_RESOURCE_URL="https://wlanpi-9be.local:8767/mcp",
        **overrides,
    )


def _make_app(settings: Settings | None = None):
    cfg = settings if settings is not None else _test_settings()
    app = Starlette(
        routes=[
            Route("/probe", _echo_token),
            Route("/mcp", _echo_token, methods=["GET", "POST"]),
            *[
                Route(path, lambda _req: JSONResponse({"ok": True}))
                for path in PUBLIC_METADATA_PATHS
            ],
        ]
    )
    return BearerTokenMiddleware(app, settings=cfg)


@pytest.fixture
def http():
    transport = httpx.ASGITransport(app=_make_app())
    return httpx.AsyncClient(transport=transport, base_url="http://testserver")


async def test_rejects_missing_authorization(http):
    response = await http.get("/probe")
    assert response.status_code == 401
    assert "Bearer" in response.json()["detail"]
    assert (
        response.headers["www-authenticate"]
        == 'Bearer resource_metadata="https://wlanpi-9be.local:8767/.well-known/oauth-protected-resource/mcp"'
    )


async def test_rejects_non_bearer_authorization(http):
    response = await http.get("/probe", headers={"Authorization": "Basic dXNlcjpwdw=="})
    assert response.status_code == 401
    assert (
        response.headers["www-authenticate"]
        == 'Bearer resource_metadata="https://wlanpi-9be.local:8767/.well-known/oauth-protected-resource/mcp"'
    )


async def test_rejects_empty_bearer(http):
    response = await http.get("/probe", headers={"Authorization": "Bearer   "})
    assert response.status_code == 401
    assert (
        response.headers["www-authenticate"]
        == 'Bearer resource_metadata="https://wlanpi-9be.local:8767/.well-known/oauth-protected-resource/mcp"'
    )


async def test_passes_token_to_downstream_context(http):
    response = await http.get(
        "/probe", headers={"Authorization": "Bearer core.jwt.abc123"}
    )
    assert response.status_code == 200
    assert response.json()["token"] == "core.jwt.abc123"


async def test_context_reset_after_request(http):
    await http.get("/probe", headers={"Authorization": "Bearer core.jwt.abc123"})
    assert current_token.get() is None


async def test_publishes_token_fingerprint_principal(http):
    token = "core.jwt.abc123"
    response = await http.get("/probe", headers={"Authorization": f"Bearer {token}"})
    assert response.status_code == 200
    expected = hashlib.sha256(token.encode()).hexdigest()
    assert response.json()["client_id"] == expected


# --- get_token() and request_base_url() read what the middleware set -------


def test_get_token_is_none_outside_any_request():
    assert get_token() is None


async def _echo_base_url(request):
    return JSONResponse({"base_url": request_base_url()})


async def test_middleware_current_request_reaches_request_base_url():
    app = Starlette(routes=[Route("/probe", _echo_base_url)])
    app.add_middleware(BearerTokenMiddleware)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as http:
        response = await http.get(
            "/probe",
            headers={
                "Authorization": "Bearer t",
                "Host": "wlanpi-9be.local:8767",
                "X-Forwarded-Proto": "https",
            },
        )
    assert response.json() == {"base_url": "https://wlanpi-9be.local:8767"}
    assert current_request.get() is None


# --- Origin check on /mcp and RFC 9728 metadata exemptions -----------------


async def test_mcp_rejects_disallowed_origin(http):
    response = await http.post(
        "/mcp",
        headers={
            "Authorization": "Bearer core.jwt.abc123",
            "Origin": "https://evil.example",
        },
    )
    assert response.status_code == 403


async def test_mcp_allows_request_without_origin(http):
    response = await http.post(
        "/mcp",
        headers={"Authorization": "Bearer core.jwt.abc123"},
    )
    assert response.status_code == 200
    assert response.json()["token"] == "core.jwt.abc123"


async def test_mcp_allows_explicitly_configured_origin():
    settings = _test_settings(WLANPI_MCP_ALLOWED_ORIGINS="https://trusted.example")
    transport = httpx.ASGITransport(app=_make_app(settings=settings))
    async with httpx.AsyncClient(
        transport=transport, base_url="http://testserver"
    ) as c:
        allowed = await c.post(
            "/mcp",
            headers={
                "Authorization": "Bearer core.jwt.abc123",
                "Origin": "https://trusted.example",
            },
        )
        denied = await c.post(
            "/mcp",
            headers={
                "Authorization": "Bearer core.jwt.abc123",
                "Origin": "https://evil.example",
            },
        )
    assert allowed.status_code == 200
    assert denied.status_code == 403


@pytest.mark.parametrize("path", PUBLIC_METADATA_PATHS)
async def test_prm_paths_exempt_from_bearer_middleware(http, path):
    response = await http.get(path)
    assert response.status_code == 200
    assert response.json() == {"ok": True}
