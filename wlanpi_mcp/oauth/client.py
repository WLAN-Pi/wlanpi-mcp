"""Hand-rolled httpx OAuth 2.1 client for WLAN Pi (RFC 8414, 7636, 7009).

Coded against the OAuth implementation plan (revision 4), sections 1.1 and 1.3:
- GET  /.well-known/oauth-authorization-server (RFC 8414)
- POST /oauth/token (application/x-www-form-urlencoded; authorization_code + PKCE S256
  and refresh_token grants with rotation)
- POST /oauth/revoke (application/x-www-form-urlencoded; RFC 7009)
"""

import asyncio
import os
import ssl
import sys
import time
import webbrowser
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlencode

import httpx

from wlanpi_mcp.oauth.loopback import (
    LoopbackCallbackServer,
    OAuthCallbackError,
    OAuthError,
)
from wlanpi_mcp.oauth.pkce import generate_pkce_pair, generate_state
from wlanpi_mcp.oauth.store import (
    DEFAULT_CLIENT_ID,
    CredentialStore,
    StoredCredentials,
)

#: RFC 8414 authorization server metadata path.
AS_METADATA_PATH = "/.well-known/oauth-authorization-server"


class OAuthDiscoveryError(OAuthError):
    """Raised when RFC 8414 authorization server metadata discovery fails."""


class OAuthTokenError(OAuthError):
    """Raised when the token endpoint rejects a grant or cannot be reached."""

    def __init__(
        self,
        error: str,
        description: str = "",
        *,
        status_code: int | None = None,
    ) -> None:
        """Initialize with RFC 6749 error fields and optional HTTP status code."""
        self.status_code = status_code
        super().__init__(error, description)


class OAuthInvalidGrantError(OAuthTokenError):
    """Raised when a refresh or code grant is rejected with ``invalid_grant``."""


@dataclass(frozen=True)
class AuthorizationServerMetadata:
    """Subset of RFC 8414 authorization server metadata used by the CLI client."""

    issuer: str
    authorization_endpoint: str
    token_endpoint: str
    revocation_endpoint: str | None = None
    registration_endpoint: str | None = None
    code_challenge_methods_supported: tuple[str, ...] = ("S256",)


@asynccontextmanager
async def _managed_http_client(
    ca_bundle: str | Path | None = None,
    http_client: httpx.AsyncClient | None = None,
    timeout: float = 15.0,
) -> AsyncIterator[httpx.AsyncClient]:
    if http_client is not None:
        yield http_client
        return
    verify: ssl.SSLContext | bool = True
    if ca_bundle is not None:
        ca_path = Path(ca_bundle)
        if not ca_path.is_file():
            raise OAuthDiscoveryError(
                "invalid_ca_bundle",
                f"CA bundle file does not exist: {ca_path}",
            )
        verify = ssl.create_default_context(cafile=str(ca_path))
    async with httpx.AsyncClient(verify=verify, timeout=timeout) as client:
        yield client


def _parse_oauth_error(response: httpx.Response) -> tuple[str, str]:
    try:
        body = response.json()
    except ValueError:
        return f"http_{response.status_code}", response.text.strip()
    if isinstance(body, dict) and isinstance(body.get("error"), str):
        desc = body.get("error_description")
        return body["error"], desc if isinstance(desc, str) else ""
    return f"http_{response.status_code}", response.text.strip()


async def discover_metadata(
    issuer_url: str,
    *,
    ca_bundle: str | Path | None = None,
    http_client: httpx.AsyncClient | None = None,
) -> AuthorizationServerMetadata:
    """Fetch and validate RFC 8414 metadata for ``issuer_url``."""
    issuer = issuer_url.strip().rstrip("/")
    metadata_url = f"{issuer}{AS_METADATA_PATH}"
    async with _managed_http_client(
        ca_bundle=ca_bundle, http_client=http_client
    ) as client:
        try:
            response = await client.get(metadata_url)
        except httpx.TransportError as exc:
            raise OAuthDiscoveryError(
                "discovery_failed",
                f"Could not reach {metadata_url}: {exc}",
            ) from exc

    if not response.is_success:
        raise OAuthDiscoveryError(
            "discovery_failed",
            f"Metadata endpoint returned HTTP {response.status_code}.",
        )
    try:
        data = response.json()
    except ValueError as exc:
        raise OAuthDiscoveryError(
            "invalid_metadata",
            f"Metadata endpoint did not return JSON: {exc}",
        ) from exc
    if not isinstance(data, dict):
        raise OAuthDiscoveryError(
            "invalid_metadata", "Metadata payload must be a JSON object."
        )

    returned_issuer = data.get("issuer")
    auth_endpoint = data.get("authorization_endpoint")
    token_endpoint = data.get("token_endpoint")
    if (
        not isinstance(returned_issuer, str)
        or not isinstance(auth_endpoint, str)
        or not isinstance(token_endpoint, str)
    ):
        raise OAuthDiscoveryError(
            "invalid_metadata",
            "Metadata missing required issuer, authorization_endpoint, or token_endpoint.",
        )
    if returned_issuer.rstrip("/") != issuer:
        raise OAuthDiscoveryError(
            "issuer_mismatch",
            f"Expected issuer {issuer!r}, got {returned_issuer!r}.",
        )

    methods_raw = data.get("code_challenge_methods_supported")
    if isinstance(methods_raw, list):
        methods = tuple(str(m) for m in methods_raw if isinstance(m, str))
        if "S256" not in methods:
            raise OAuthDiscoveryError(
                "unsupported_pkce",
                "Authorization server does not advertise S256 PKCE support.",
            )
    else:
        methods = ("S256",)

    revocation = data.get("revocation_endpoint")
    registration = data.get("registration_endpoint")
    return AuthorizationServerMetadata(
        issuer=issuer,
        authorization_endpoint=auth_endpoint,
        token_endpoint=token_endpoint,
        revocation_endpoint=revocation if isinstance(revocation, str) else None,
        registration_endpoint=registration if isinstance(registration, str) else None,
        code_challenge_methods_supported=methods,
    )


def build_authorization_url(
    metadata: AuthorizationServerMetadata,
    *,
    redirect_uri: str,
    code_challenge: str,
    state: str,
    client_id: str = DEFAULT_CLIENT_ID,
    scope: str = "wlanpi",
    resource: str | None = None,
) -> str:
    """Build the OAuth 2.1 authorization URL with PKCE S256 parameters."""
    params: dict[str, str] = {
        "response_type": "code",
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "code_challenge": code_challenge,
        "code_challenge_method": "S256",
        "state": state,
        "scope": scope,
    }
    if resource:
        params["resource"] = resource
    separator = "&" if "?" in metadata.authorization_endpoint else "?"
    return f"{metadata.authorization_endpoint}{separator}{urlencode(params)}"


def _credentials_from_token_response(
    issuer: str,
    data: dict[str, Any],
    *,
    client_id: str,
    fallback_refresh_token: str | None = None,
    fallback_scope: str = "wlanpi",
) -> StoredCredentials:
    access_token = data.get("access_token")
    refresh_token = data.get("refresh_token") or fallback_refresh_token
    if not isinstance(access_token, str) or not access_token:
        raise OAuthTokenError(
            "invalid_response", "Token response missing access_token."
        )
    if not isinstance(refresh_token, str) or not refresh_token:
        raise OAuthTokenError(
            "invalid_response", "Token response missing refresh_token."
        )
    expires_in = data.get("expires_in", 3600)
    try:
        ttl = float(expires_in)
    except (TypeError, ValueError) as exc:
        raise OAuthTokenError("invalid_response", "Invalid expires_in value.") from exc
    scope = data.get("scope")
    token_type = data.get("token_type")
    return StoredCredentials(
        issuer=issuer,
        access_token=access_token,
        refresh_token=refresh_token,
        expires_at=time.time() + ttl,
        client_id=client_id,
        scope=scope if isinstance(scope, str) else fallback_scope,
        token_type=token_type if isinstance(token_type, str) else "Bearer",
    )


async def exchange_code(
    metadata: AuthorizationServerMetadata,
    *,
    code: str,
    code_verifier: str,
    redirect_uri: str,
    client_id: str = DEFAULT_CLIENT_ID,
    resource: str | None = None,
    ca_bundle: str | Path | None = None,
    http_client: httpx.AsyncClient | None = None,
) -> StoredCredentials:
    """Exchange an authorization code and PKCE verifier for access and refresh tokens."""
    form: dict[str, str] = {
        "grant_type": "authorization_code",
        "code": code,
        "code_verifier": code_verifier,
        "redirect_uri": redirect_uri,
        "client_id": client_id,
    }
    if resource:
        form["resource"] = resource

    async with _managed_http_client(
        ca_bundle=ca_bundle, http_client=http_client
    ) as client:
        try:
            response = await client.post(metadata.token_endpoint, data=form)
        except httpx.TransportError as exc:
            raise OAuthTokenError(
                "network_error", f"Could not reach token endpoint: {exc}"
            ) from exc

    if not response.is_success:
        err, desc = _parse_oauth_error(response)
        if err == "invalid_grant":
            raise OAuthInvalidGrantError(err, desc, status_code=response.status_code)
        raise OAuthTokenError(err, desc, status_code=response.status_code)

    try:
        data = response.json()
    except ValueError as exc:
        raise OAuthTokenError(
            "invalid_response", f"Token endpoint did not return JSON: {exc}"
        ) from exc
    if not isinstance(data, dict):
        raise OAuthTokenError(
            "invalid_response", "Token response must be a JSON object."
        )
    return _credentials_from_token_response(metadata.issuer, data, client_id=client_id)


async def refresh_credentials(
    issuer_url: str,
    *,
    store: CredentialStore | None = None,
    metadata: AuthorizationServerMetadata | None = None,
    resource: str | None = None,
    ca_bundle: str | Path | None = None,
    http_client: httpx.AsyncClient | None = None,
) -> StoredCredentials:
    """Refresh stored credentials for ``issuer_url``, persisting rotated refresh tokens.

    Clears stored credentials if the authorization server returns
    ``invalid_grant``. Leaves stored credentials intact on transient errors
    such as HTTP 503 ``temporarily_unavailable``.
    """
    cred_store = store if store is not None else CredentialStore()
    issuer = issuer_url.strip().rstrip("/")
    current = cred_store.load(issuer)
    if current is None:
        raise OAuthInvalidGrantError(
            "invalid_grant", f"No stored credentials for issuer {issuer}."
        )

    as_meta = (
        metadata
        if metadata is not None
        else await discover_metadata(
            issuer, ca_bundle=ca_bundle, http_client=http_client
        )
    )
    form: dict[str, str] = {
        "grant_type": "refresh_token",
        "refresh_token": current.refresh_token,
        "client_id": current.client_id,
    }
    if resource:
        form["resource"] = resource

    async with _managed_http_client(
        ca_bundle=ca_bundle, http_client=http_client
    ) as client:
        try:
            response = await client.post(as_meta.token_endpoint, data=form)
        except httpx.TransportError as exc:
            raise OAuthTokenError(
                "network_error", f"Could not reach token endpoint: {exc}"
            ) from exc

    if not response.is_success:
        err, desc = _parse_oauth_error(response)
        if err == "invalid_grant":
            cred_store.delete(issuer)
            raise OAuthInvalidGrantError(err, desc, status_code=response.status_code)
        raise OAuthTokenError(err, desc, status_code=response.status_code)

    try:
        data = response.json()
    except ValueError as exc:
        raise OAuthTokenError(
            "invalid_response", f"Token endpoint did not return JSON: {exc}"
        ) from exc
    if not isinstance(data, dict):
        raise OAuthTokenError(
            "invalid_response", "Token response must be a JSON object."
        )

    updated = _credentials_from_token_response(
        as_meta.issuer,
        data,
        client_id=current.client_id,
        fallback_refresh_token=current.refresh_token,
        fallback_scope=current.scope,
    )
    cred_store.save(updated)
    return updated


async def revoke_credentials(
    issuer_url: str,
    *,
    store: CredentialStore | None = None,
    metadata: AuthorizationServerMetadata | None = None,
    ca_bundle: str | Path | None = None,
    http_client: httpx.AsyncClient | None = None,
) -> bool:
    """Revoke stored refresh token at the authorization server and delete local credentials."""
    cred_store = store if store is not None else CredentialStore()
    issuer = issuer_url.strip().rstrip("/")
    current = cred_store.load(issuer)
    if current is None:
        return False

    try:
        as_meta = (
            metadata
            if metadata is not None
            else await discover_metadata(
                issuer, ca_bundle=ca_bundle, http_client=http_client
            )
        )
        if as_meta.revocation_endpoint:
            async with _managed_http_client(
                ca_bundle=ca_bundle, http_client=http_client
            ) as client:
                await client.post(
                    as_meta.revocation_endpoint,
                    data={
                        "token": current.refresh_token,
                        "token_type_hint": "refresh_token",
                        "client_id": current.client_id,
                    },
                )
    finally:
        cred_store.delete(issuer)
    return True


def _can_launch_browser() -> bool:
    """Return True when the environment appears capable of opening a browser."""
    if sys.platform in ("darwin", "win32"):
        return True
    return bool(
        os.environ.get("BROWSER")
        or os.environ.get("DISPLAY")
        or os.environ.get("WAYLAND_DISPLAY")
    )


def _launch_browser(
    auth_url: str,
    open_browser: Callable[[str], Any] | None = None,
) -> bool:
    """Attempt to open ``auth_url`` in a browser; return False if manual open is needed."""
    if open_browser is not None:
        try:
            return open_browser(auth_url) is not False
        except webbrowser.Error:
            return False
    if not _can_launch_browser():
        return False
    try:
        return bool(webbrowser.open(auth_url))
    except webbrowser.Error:
        return False


async def login(
    issuer_url: str,
    *,
    store: CredentialStore | None = None,
    client_id: str = DEFAULT_CLIENT_ID,
    scope: str = "wlanpi",
    resource: str | None = None,
    ca_bundle: str | Path | None = None,
    open_browser: Callable[[str], Any] | None = None,
    timeout: float = 180.0,
    http_client: httpx.AsyncClient | None = None,
) -> StoredCredentials:
    """Run the full OAuth 2.1 browser + loopback PKCE login flow and save credentials."""
    cred_store = store if store is not None else CredentialStore()
    metadata = await discover_metadata(
        issuer_url, ca_bundle=ca_bundle, http_client=http_client
    )
    verifier, challenge = generate_pkce_pair()
    state = generate_state()

    with LoopbackCallbackServer() as server:
        auth_url = build_authorization_url(
            metadata,
            redirect_uri=server.redirect_uri,
            code_challenge=challenge,
            state=state,
            client_id=client_id,
            scope=scope,
            resource=resource,
        )
        if not _launch_browser(auth_url, open_browser=open_browser):
            print(
                f"Open this URL in a browser to complete login:\n{auth_url}",
                flush=True,
            )
        callback = await asyncio.to_thread(server.wait_for_callback, state, timeout)

    if callback.iss is not None and callback.iss.rstrip("/") != metadata.issuer:
        raise OAuthCallbackError(
            "issuer_mismatch",
            f"Callback issuer {callback.iss!r} did not match {metadata.issuer!r}.",
        )

    credentials = await exchange_code(
        metadata,
        code=callback.code,
        code_verifier=verifier,
        redirect_uri=server.redirect_uri,
        client_id=client_id,
        resource=resource,
        ca_bundle=ca_bundle,
        http_client=http_client,
    )
    cred_store.save(credentials)
    return credentials
