"""Tests for capture storage directory resolution and stdio fallback."""

import logging
import os
import tempfile
from pathlib import Path

import pytest

from wlanpi_mcp.capture import storage
from wlanpi_mcp.config import DEFAULT_PCAP_CAPTURE_DIR, Settings


def test_capture_dir_uses_default_when_writable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(storage, "_warned_fallback_capture_dir", False)
    monkeypatch.setattr(storage, "get_settings", lambda: Settings(_env_file=None))
    monkeypatch.setattr(storage, "_is_dir_writable", lambda _p: True)

    assert storage.capture_dir() == os.path.realpath(DEFAULT_PCAP_CAPTURE_DIR)


def test_capture_dir_falls_back_to_xdg_runtime_dir_when_default_unwritable(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    runtime_dir = tmp_path / "runtime"
    runtime_dir.mkdir(mode=0o700)

    monkeypatch.setattr(storage, "_warned_fallback_capture_dir", False)
    monkeypatch.setattr(storage, "get_settings", lambda: Settings(_env_file=None))
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(runtime_dir))
    monkeypatch.setattr(
        storage,
        "_is_dir_writable",
        lambda p: os.path.realpath(p) != os.path.realpath(DEFAULT_PCAP_CAPTURE_DIR),
    )

    expected = os.path.realpath(runtime_dir / "wlanpi-mcp" / "captures")
    with caplog.at_level(logging.WARNING, logger=storage.__name__):
        assert storage.capture_dir() == expected
        path, fh = storage.open_capture_file("sess-1")
        try:
            fh.write(b"pcapng")
        finally:
            fh.close()

    assert Path(path).parent == Path(expected)
    assert storage.within_capture_dir(path) is True
    warnings = [r for r in caplog.records if r.levelno == logging.WARNING]
    assert len(warnings) == 1
    assert "PCAP_CAPTURE_DIR" in warnings[0].getMessage()


def test_capture_dir_falls_back_to_uid_tempdir_without_xdg_runtime_dir(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(storage, "_warned_fallback_capture_dir", False)
    monkeypatch.setattr(storage, "get_settings", lambda: Settings(_env_file=None))
    monkeypatch.delenv("XDG_RUNTIME_DIR", raising=False)
    monkeypatch.setattr(storage, "_is_dir_writable", lambda _p: False)

    expected = os.path.realpath(
        os.path.join(tempfile.gettempdir(), f"wlanpi-mcp-{os.getuid()}", "captures")
    )
    assert storage.capture_dir() == expected


def test_capture_dir_honors_explicit_override_even_when_unwritable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(storage, "_warned_fallback_capture_dir", False)
    monkeypatch.setenv("PCAP_CAPTURE_DIR", DEFAULT_PCAP_CAPTURE_DIR)
    monkeypatch.setattr(storage, "get_settings", lambda: Settings(_env_file=None))
    monkeypatch.setattr(storage, "_is_dir_writable", lambda _p: False)

    assert storage.capture_dir() == os.path.realpath(DEFAULT_PCAP_CAPTURE_DIR)


def test_is_dir_writable_handles_missing_and_denied_ancestors(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert storage._is_dir_writable(str(tmp_path / "nested" / "captures")) is True

    denied = tmp_path / "locked"
    denied.mkdir()
    real_stat = os.stat

    def fake_stat(path: object, *args: object, **kwargs: object) -> os.stat_result:
        if Path(os.fspath(path)) == denied / "captures":  # type: ignore[arg-type]
            raise PermissionError(13, "Permission denied", str(path))
        return real_stat(path, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(os, "stat", fake_stat)
    assert storage._is_dir_writable(str(denied / "captures")) is False
