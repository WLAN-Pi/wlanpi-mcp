"""Server configuration via pydantic settings loaded from the config file."""

import logging

from pydantic_settings import BaseSettings, SettingsConfigDict

log = logging.getLogger(__name__)

DEFAULT_ENV_FILE = "/etc/wlanpi-mcp/config.env"
DEFAULT_PCAP_CAPTURE_DIR = "/tmp/wlanpi-mcp/captures"

_warned_unreadable_env_file = False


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

    model_config = SettingsConfigDict(
        env_file=DEFAULT_ENV_FILE,
        env_file_encoding="utf-8",
        extra="ignore",
    )


def get_settings() -> Settings:
    """Return the server settings from the config file.

    When the default config file exists but is unreadable (for example, when
    running stdio mode as a user other than ``wlanpi-mcp``), log a warning once
    and fall back to environment variables and built-in defaults.
    """
    global _warned_unreadable_env_file
    try:
        return Settings()
    except PermissionError:
        if not _warned_unreadable_env_file:
            _warned_unreadable_env_file = True
            log.warning(
                "Cannot read %s (permission denied); continuing with "
                "environment variables and defaults.",
                Settings.model_config.get("env_file", DEFAULT_ENV_FILE),
            )
        return Settings(_env_file=None)
