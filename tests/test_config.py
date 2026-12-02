"""Tests for wlanpi_mcp configuration defaults."""

from pathlib import Path

from wlanpi_mcp import config
from wlanpi_mcp.config import Settings


def test_loopback_only_bind_default() -> None:
    """The daemon must stay loopback-only so only nginx fronts the public ports."""
    assert Settings(_env_file=None).WLANPI_MCP_HOST == "127.0.0.1"


def test_oauth_defaults_derive_from_eth0_mac(tmp_path: Path, monkeypatch) -> None:
    mac_file = tmp_path / "address"
    mac_file.write_text("aa:bb:cc:dd:ee:9b\n")
    monkeypatch.setattr(config, "_ETH0_ADDRESS_PATH", mac_file)

    settings = Settings(_env_file=None)
    assert settings.oauth_issuer == "https://wlanpi-e9b.local"
    assert settings.mcp_resource_url == "https://wlanpi-e9b.local:8767/mcp"
    assert (
        settings.protected_resource_metadata_url()
        == "https://wlanpi-e9b.local:8767/.well-known/oauth-protected-resource/mcp"
    )
    assert settings.allowed_origins() == frozenset()


def test_oauth_defaults_fall_back_to_hostname_without_eth0(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setattr(config, "_ETH0_ADDRESS_PATH", tmp_path / "missing")
    monkeypatch.setattr(config.socket, "gethostname", lambda: "wlanpi-dev")

    settings = Settings(_env_file=None)
    assert settings.oauth_issuer == "https://wlanpi-dev.local"
    assert settings.mcp_resource_url == "https://wlanpi-dev.local:8767/mcp"


def test_oauth_explicit_overrides_and_allowed_origins() -> None:
    settings = Settings(
        _env_file=None,
        WLANPI_OAUTH_ISSUER="https://custom.local/",
        WLANPI_MCP_RESOURCE_URL="https://custom.local:8767/mcp/",
        WLANPI_MCP_ALLOWED_ORIGINS=" https://a.example , https://b.example ",
    )
    assert settings.oauth_issuer == "https://custom.local"
    assert settings.mcp_resource_url == "https://custom.local:8767/mcp"
    assert (
        settings.protected_resource_metadata_url()
        == "https://custom.local:8767/.well-known/oauth-protected-resource/mcp"
    )
    assert settings.allowed_origins() == frozenset(
        {"https://a.example", "https://b.example"}
    )
