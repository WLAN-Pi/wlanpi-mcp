"""Server configuration via pydantic settings loaded from the config file."""

import logging
import socket
from pathlib import Path
from urllib.parse import urlsplit

from pydantic_settings import BaseSettings, SettingsConfigDict

log = logging.getLogger(__name__)

DEFAULT_ENV_FILE = "/etc/wlanpi-mcp/config.env"
DEFAULT_PCAP_CAPTURE_DIR = "/tmp/wlanpi-mcp/captures"

_warned_unreadable_env_file = False
_ETH0_ADDRESS_PATH = Path("/sys/class/net/eth0/address")
_HEX_CHARS = frozenset("0123456789abcdefABCDEF")


def default_device_fqdn() -> str:
    """Return ``wlanpi-<last3>.local`` from eth0 MAC, or ``<hostname>.local``."""
    try:
        mac = _ETH0_ADDRESS_PATH.read_text().strip().replace(":", "")
        if len(mac) >= 3 and all(ch in _HEX_CHARS for ch in mac):
            return f"wlanpi-{mac[-3:].lower()}.local"
    except OSError:
        pass
    host = socket.gethostname().strip() or "wlanpi"
    return host if host.endswith(".local") else f"{host}.local"


class Settings(BaseSettings):
    """Pydantic settings for the WLAN Pi MCP server."""

    WLANPI_CORE_URL: str = "https://localhost:31415"
    WLANPI_CORE_CA: str = "/etc/nginx/ssl/self-signed-wlanpi.cert"
    # Fallback wlanpi-core JWT for stdio transport, where there is no HTTP
    # Authorization header to pass through. Leave empty in HTTP/daemon mode.
    WLANPI_CORE_TOKEN: str = ""
    # Gate for the reboot_device/shutdown_device tools. Set false to prevent
    # MCP clients from power-cycling the device.
    ALLOW_POWER_CONTROL: bool = True
    # Loopback-only: nginx fronts the HTTP daemon with TLS on 8767, so the JWT
    # never crosses the LAN in cleartext.
    WLANPI_MCP_HOST: str = "127.0.0.1"
    # 8768: loopback-only upstream for the nginx front on 8767.
    # Avoids colliding with the wlanpi-fpms2 state service on 8765.
    WLANPI_MCP_PORT: int = 8768
    LOG_LEVEL: str = "INFO"
    # File-backed capture (start_pcap_file/fetch_pcap_file). Raw pcapng files
    # are written here and fetch refuses any path outside this directory.
    PCAP_CAPTURE_DIR: str = DEFAULT_PCAP_CAPTURE_DIR
    # Ceiling on a single file capture's duration, in seconds.
    PCAP_MAX_DURATION_S: int = 3600
    # Canonical OAuth 2.1 authorization server issuer (matches wlanpi-core's
    # OAUTH_ISSUER). Empty defaults to https://<expected-hostname>.local.
    WLANPI_OAUTH_ISSUER: str = ""
    # Canonical MCP resource identifier (matches wlanpi-core's
    # OAUTH_MCP_RESOURCE). Empty defaults to https://<expected-hostname>.local:8767/mcp.
    WLANPI_MCP_RESOURCE_URL: str = ""
    # Comma-separated browser Origin values permitted on /mcp. Empty denies
    # all requests carrying an Origin header; non-browser clients omit Origin.
    WLANPI_MCP_ALLOWED_ORIGINS: str = ""
    # Accept legacy wlanpi-core JWTs that carry no 'aud' claim (compat default on).
    WLANPI_MCP_ACCEPT_LEGACY_TOKENS: bool = True

    model_config = SettingsConfigDict(
        env_file=DEFAULT_ENV_FILE,
        env_file_encoding="utf-8",
        extra="ignore",
    )

    @property
    def oauth_issuer(self) -> str:
        """Return the configured OAuth issuer or the default device origin."""
        configured = self.WLANPI_OAUTH_ISSUER.strip().rstrip("/")
        if configured:
            return configured
        return f"https://{default_device_fqdn()}"

    @property
    def mcp_resource_url(self) -> str:
        """Return the configured MCP resource URL or the default :8767/mcp URL."""
        configured = self.WLANPI_MCP_RESOURCE_URL.strip().rstrip("/")
        if configured:
            return configured
        return f"https://{default_device_fqdn()}:8767/mcp"

    def allowed_origins(self) -> frozenset[str]:
        """Return the set of explicitly permitted Origin header values for /mcp."""
        return frozenset(
            origin.strip()
            for origin in self.WLANPI_MCP_ALLOWED_ORIGINS.split(",")
            if origin.strip()
        )

    def protected_resource_metadata_url(self) -> str:
        """Return the RFC 9728 path-aware metadata URL for the MCP resource."""
        parsed = urlsplit(self.mcp_resource_url)
        origin = f"{parsed.scheme}://{parsed.netloc}"
        path = parsed.path.rstrip("/")
        if path:
            return f"{origin}/.well-known/oauth-protected-resource{path}"
        return f"{origin}/.well-known/oauth-protected-resource"


def get_settings() -> Settings:
    """Return the server settings from the config file.

    When the default config file exists but is unreadable (for example, when
    running stdio mode or CLI subcommands as a user other than ``wlanpi-mcp``),
    log an info message once and fall back to environment variables and
    built-in defaults.
    """
    global _warned_unreadable_env_file
    try:
        return Settings()
    except PermissionError:
        if not _warned_unreadable_env_file:
            _warned_unreadable_env_file = True
            log.info(
                "Cannot read %s (permission denied); continuing with "
                "environment variables and defaults.",
                Settings.model_config.get("env_file", DEFAULT_ENV_FILE),
            )
        return Settings(_env_file=None)
