"""Packaging tests for the wlanpi-mcp Debian unit, scripts, and tmpfiles config."""

import configparser
import re
import subprocess
from pathlib import Path

from wlanpi_mcp.config import Settings

REPO = Path(__file__).resolve().parent.parent
DEBIAN = REPO / "debian"
SERVICE_FILE = DEBIAN / "wlanpi-mcp.service"
CONTROL_FILE = DEBIAN / "control"
POSTINST_FILE = DEBIAN / "postinst"
POSTRM_FILE = DEBIAN / "postrm"
TMPFILES_FILE = DEBIAN / "wlanpi-mcp.tmpfiles"
CONFIG_EXAMPLE_FILE = REPO / "install" / "etc" / "wlanpi-mcp" / "config.env.example"


def _extract_package_depends(control_text: str, package_name: str) -> list[str]:
    """Extract comma-separated Depends entries for a package stanza."""
    stanzas = re.split(r"\n\s*\n", control_text.strip())
    for stanza in stanzas:
        lines = stanza.splitlines()
        if not any(line.strip() == f"Package: {package_name}" for line in lines):
            continue
        depends_lines: list[str] = []
        in_depends = False
        for line in lines:
            if line.startswith("Depends:"):
                depends_lines.append(line.removeprefix("Depends:"))
                in_depends = True
            elif in_depends and line[:1] in (" ", "\t"):
                depends_lines.append(line)
            else:
                in_depends = False
        raw = " ".join(depends_lines)
        return [item.strip() for item in raw.split(",") if item.strip()]
    raise AssertionError(f"Package stanza {package_name!r} not found in debian/control")


def _extract_case_block(script_text: str, case_name: str) -> str:
    """Return the shell case body for ``case_name) ... ;;``."""
    pattern = rf"^\s*{re.escape(case_name)}\)(.*?)^\s*;;"
    match = re.search(pattern, script_text, re.MULTILINE | re.DOTALL)
    assert match is not None, f"Case {case_name!r} not found"
    return match.group(1)


def test_service_unit_runs_as_wlanpi_mcp() -> None:
    unit = configparser.ConfigParser(interpolation=None, strict=False)
    unit.optionxform = str  # type: ignore[assignment]
    unit.read(SERVICE_FILE)

    service = unit["Service"]
    assert service["User"] == "wlanpi-mcp"
    assert service["Group"] == "wlanpi-mcp"
    assert service["EnvironmentFile"] == "/etc/wlanpi-mcp/config.env"
    assert service["Environment"] == "PYTHONDONTWRITEBYTECODE=1"
    assert service["ExecStart"].startswith("/opt/wlanpi-mcp/bin/python")


def test_control_depends_on_adduser() -> None:
    deps = _extract_package_depends(CONTROL_FILE.read_text(), "wlanpi-mcp")
    assert "adduser" in deps


def test_tmpfiles_config_matches_capture_dir() -> None:
    lines = [
        line.strip()
        for line in TMPFILES_FILE.read_text().splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]
    assert lines == ["d /tmp/wlanpi-mcp 0750 wlanpi-mcp wlanpi-mcp -"]
    assert Path(Settings(_env_file=None).PCAP_CAPTURE_DIR).parent == Path(
        "/tmp/wlanpi-mcp"
    )


def test_config_env_example_documents_service_user() -> None:
    text = CONFIG_EXAMPLE_FILE.read_text()
    assert "wlanpi-mcp" in text
    assert "root:wlanpi-mcp" in text
    assert "0640" in text


def test_maintainer_scripts_valid_posix_sh() -> None:
    for script in (POSTINST_FILE, POSTRM_FILE):
        result = subprocess.run(
            ["sh", "-n", str(script)],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        assert result.returncode == 0, f"{script.name}: {result.stderr}"


def test_postinst_creates_user_and_migrates_permissions() -> None:
    text = POSTINST_FILE.read_text()
    assert "getent passwd wlanpi-mcp" in text
    assert "adduser" in text
    assert "--system" in text
    assert "--group" in text
    assert "--no-create-home" in text
    assert "--home /nonexistent" in text
    assert "--shell /usr/sbin/nologin" in text
    assert "--gecos" not in text
    assert "wlanpi-mcp" in text

    assert 'chmod 640 "$CONFIG_FILE"' in text
    assert 'chown root:wlanpi-mcp "$CONFIG_FILE"' in text
    assert "root:wlanpi " not in text
    assert 'root:wlanpi"' not in text

    assert "[ -d /tmp/wlanpi-mcp ] && [ ! -L /tmp/wlanpi-mcp ]" in text
    assert "chown -R -h wlanpi-mcp:wlanpi-mcp /tmp/wlanpi-mcp" in text
    assert "chmod 0750 /tmp/wlanpi-mcp" in text
    assert text.index("adduser") < text.index("#DEBHELPER#")


def test_postrm_removes_user_only_on_purge() -> None:
    text = POSTRM_FILE.read_text()
    purge_block = _extract_case_block(text, "purge")
    remove_block = _extract_case_block(text, "remove")

    assert "command -v deluser" in purge_block
    assert "deluser --system" in purge_block
    assert "command -v delgroup" in purge_block
    assert "delgroup --system --only-if-empty" in purge_block
    assert "wlanpi-mcp" in purge_block

    assert "deluser" not in remove_block
    assert "delgroup" not in remove_block
