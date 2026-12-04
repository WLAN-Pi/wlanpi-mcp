"""OAuth 2.1 client package for WLAN Pi MCP (discovery, PKCE, loopback, token store)."""

from wlanpi_mcp.oauth.client import (
    AS_METADATA_PATH,
    AuthorizationServerMetadata,
    OAuthDiscoveryError,
    OAuthInvalidGrantError,
    OAuthTokenError,
    build_authorization_url,
    discover_metadata,
    exchange_code,
    login,
    refresh_credentials,
    revoke_credentials,
)
from wlanpi_mcp.oauth.loopback import (
    CallbackResult,
    LoopbackCallbackServer,
    OAuthCallbackError,
    OAuthError,
)
from wlanpi_mcp.oauth.pkce import (
    compute_code_challenge,
    generate_code_verifier,
    generate_pkce_pair,
    generate_state,
)
from wlanpi_mcp.oauth.store import (
    DEFAULT_CLIENT_ID,
    CredentialStore,
    StoredCredentials,
    default_credentials_path,
)

__all__ = [
    "AS_METADATA_PATH",
    "DEFAULT_CLIENT_ID",
    "AuthorizationServerMetadata",
    "CallbackResult",
    "CredentialStore",
    "LoopbackCallbackServer",
    "OAuthCallbackError",
    "OAuthDiscoveryError",
    "OAuthError",
    "OAuthInvalidGrantError",
    "OAuthTokenError",
    "StoredCredentials",
    "build_authorization_url",
    "compute_code_challenge",
    "default_credentials_path",
    "discover_metadata",
    "exchange_code",
    "generate_code_verifier",
    "generate_pkce_pair",
    "generate_state",
    "login",
    "refresh_credentials",
    "revoke_credentials",
]
