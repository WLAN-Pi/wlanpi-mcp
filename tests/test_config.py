"""Tests for wlanpi_mcp configuration defaults and unreadable config tolerance."""

import builtins
import logging
import os
from pathlib import Path

import pytest

from wlanpi_mcp import config
from wlanpi_mcp.config import Settings, get_settings


def test_loopback_only_bind_default() -> None:
    """The daemon must stay loopback-only so only nginx fronts the public ports."""
    assert Settings(_env_file=None).WLANPI_MCP_HOST == "127.0.0.1"


def test_get_settings_tolerates_unreadable_env_file_and_warns_once(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    unreadable = tmp_path / "config.env"
    unreadable.write_text("LOG_LEVEL=ERROR\nWLANPI_CORE_TOKEN=from-file\n")

    monkeypatch.setattr(config, "_warned_unreadable_env_file", False)
    monkeypatch.setitem(Settings.model_config, "env_file", str(unreadable))
    monkeypatch.setenv("WLANPI_CORE_TOKEN", "from-env")
    monkeypatch.setenv("LOG_LEVEL", "DEBUG")

    real_open = builtins.open

    def deny_env_file(file: object, *args: object, **kwargs: object) -> object:
        if os.fspath(file) == str(unreadable):  # type: ignore[arg-type]
            raise PermissionError(13, "Permission denied", str(unreadable))
        return real_open(file, *args, **kwargs)  # type: ignore[call-overload]

    if os.geteuid() != 0:
        unreadable.chmod(0)
    else:
        monkeypatch.setattr(builtins, "open", deny_env_file)

    try:
        with caplog.at_level(logging.INFO, logger=config.__name__):
            first = get_settings()
            second = get_settings()
    finally:
        unreadable.chmod(0o600)

    assert first.WLANPI_CORE_TOKEN == "from-env"
    assert first.LOG_LEVEL == "DEBUG"
    assert first.WLANPI_MCP_HOST == "127.0.0.1"
    assert second.WLANPI_CORE_TOKEN == "from-env"

    infos = [r for r in caplog.records if r.levelno == logging.INFO]
    warnings = [r for r in caplog.records if r.levelno >= logging.WARNING]
    assert len(infos) == 1
    assert warnings == []
    assert str(unreadable) in infos[0].getMessage()
    assert "permission denied" in infos[0].getMessage().lower()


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
