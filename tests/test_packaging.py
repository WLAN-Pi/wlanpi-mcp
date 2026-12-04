"""Packaging tests for the wlanpi-mcp Debian unit, scripts, and tmpfiles config."""

import configparser
import os
import re
import stat
import subprocess
from dataclasses import dataclass
from pathlib import Path

import pytest

from wlanpi_mcp.config import Settings

REPO = Path(__file__).resolve().parent.parent
DEBIAN = REPO / "debian"
SERVICE_FILE = DEBIAN / "wlanpi-mcp.service"
CONTROL_FILE = DEBIAN / "control"
POSTINST_FILE = DEBIAN / "postinst"
POSTRM_FILE = DEBIAN / "postrm"
TMPFILES_FILE = DEBIAN / "wlanpi-mcp.tmpfiles"
CONFIG_EXAMPLE_FILE = REPO / "install" / "etc" / "wlanpi-mcp" / "config.env.example"


def _write_exe(path: Path, body: str) -> None:
    path.write_text(body)
    path.chmod(path.stat().st_mode | stat.S_IXUSR)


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


@dataclass
class PostinstSandbox:
    """Isolated execution harness for debian/postinst with stub system commands."""

    script: Path
    bin_dir: Path
    config_dir: Path
    tmp_dir: Path
    calls_log: Path

    def run(
        self,
        action: str = "configure",
        *,
        user_exists: bool = False,
    ) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["sh", str(self.script), action],
            env={
                **os.environ,
                "PATH": f"{self.bin_dir}:{os.environ['PATH']}",
                "CALLS_LOG": str(self.calls_log),
                "STUB_USER_EXISTS": "1" if user_exists else "0",
            },
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )

    def calls(self) -> list[str]:
        if not self.calls_log.exists():
            return []
        return self.calls_log.read_text().splitlines()


@pytest.fixture
def postinst_sandbox(tmp_path: Path) -> PostinstSandbox:
    config_dir = tmp_path / "etc-wlanpi-mcp"
    tmp_dir = tmp_path / "tmp-wlanpi-mcp"
    fake_cert = tmp_path / "no-cert"
    calls_log = tmp_path / "calls.log"

    raw = POSTINST_FILE.read_text()
    assert "CONFIG_DIR=/etc/wlanpi-mcp" in raw
    assert "/tmp/wlanpi-mcp" in raw
    rewritten = (
        raw.replace("CONFIG_DIR=/etc/wlanpi-mcp", f"CONFIG_DIR={config_dir}")
        .replace("/tmp/wlanpi-mcp", str(tmp_dir))
        .replace("/etc/nginx/ssl/self-signed-wlanpi.cert", str(fake_cert))
    )
    script = tmp_path / "postinst"
    _write_exe(script, rewritten)

    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    _write_exe(
        bin_dir / "getent",
        '#!/bin/sh\necho "getent $*" >> "$CALLS_LOG"\n'
        '[ "${STUB_USER_EXISTS:-0}" = "1" ]\n',
    )
    for cmd in ("adduser", "chown", "chmod"):
        _write_exe(
            bin_dir / cmd,
            f'#!/bin/sh\necho "{cmd} $*" >> "$CALLS_LOG"\nexit 0\n',
        )
    _write_exe(bin_dir / "ischroot", "#!/bin/sh\nexit 0\n")

    return PostinstSandbox(
        script=script,
        bin_dir=bin_dir,
        config_dir=config_dir,
        tmp_dir=tmp_dir,
        calls_log=calls_log,
    )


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
    assert "PCAP_CAPTURE_DIR" in text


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


def test_postinst_fresh_install_creates_user_and_sets_config_perms(
    postinst_sandbox: PostinstSandbox,
) -> None:
    result = postinst_sandbox.run("configure", user_exists=False)
    assert result.returncode == 0, result.stdout + result.stderr

    calls = postinst_sandbox.calls()
    adduser_calls = [c for c in calls if c.startswith("adduser ")]
    assert len(adduser_calls) == 1
    adduser_cmd = adduser_calls[0]
    for flag in (
        "--system",
        "--group",
        "--no-create-home",
        "--home /nonexistent",
        "--shell /usr/sbin/nologin",
        "wlanpi-mcp",
    ):
        assert flag in adduser_cmd
    assert "--gecos" not in adduser_cmd

    config_file = postinst_sandbox.config_dir / "config.env"
    assert config_file.is_file()
    assert f"chmod 640 {config_file}" in calls
    assert f"chown root:wlanpi-mcp {config_file}" in calls
    assert calls.index(adduser_cmd) < calls.index(
        f"chown root:wlanpi-mcp {config_file}"
    )
    assert not any(str(postinst_sandbox.tmp_dir) in c for c in calls)


def test_postinst_upgrade_is_idempotent_when_user_exists(
    postinst_sandbox: PostinstSandbox,
) -> None:
    postinst_sandbox.config_dir.mkdir(parents=True)
    config_file = postinst_sandbox.config_dir / "config.env"
    config_file.write_text(
        "WLANPI_CORE_URL=https://localhost:31415\n"
        "WLANPI_CORE_CA=/etc/nginx/ssl/self-signed-wlanpi.cert\n"
        "LOG_LEVEL=DEBUG\n"
    )

    result = postinst_sandbox.run("configure", user_exists=True)
    assert result.returncode == 0, result.stdout + result.stderr

    calls = postinst_sandbox.calls()
    assert not any(c.startswith("adduser ") for c in calls)
    assert "LOG_LEVEL=DEBUG" in config_file.read_text()
    assert f"chmod 640 {config_file}" in calls
    assert f"chown root:wlanpi-mcp {config_file}" in calls


def test_postinst_upgrade_migrates_existing_capture_dir(
    postinst_sandbox: PostinstSandbox,
) -> None:
    (postinst_sandbox.tmp_dir / "captures").mkdir(parents=True)

    result = postinst_sandbox.run("configure", user_exists=True)
    assert result.returncode == 0, result.stdout + result.stderr

    calls = postinst_sandbox.calls()
    assert f"chown -R -h wlanpi-mcp:wlanpi-mcp {postinst_sandbox.tmp_dir}" in calls
    assert f"chmod 0750 {postinst_sandbox.tmp_dir}" in calls


def test_postinst_skips_symlinked_capture_dir(
    postinst_sandbox: PostinstSandbox,
    tmp_path: Path,
) -> None:
    target = tmp_path / "elsewhere"
    target.mkdir()
    postinst_sandbox.tmp_dir.symlink_to(target)

    result = postinst_sandbox.run("configure", user_exists=True)
    assert result.returncode == 0, result.stdout + result.stderr

    calls = postinst_sandbox.calls()
    assert not any(str(postinst_sandbox.tmp_dir) in c for c in calls)


def test_postinst_debhelper_runs_after_user_creation() -> None:
    text = POSTINST_FILE.read_text()
    assert text.index("adduser") < text.index("#DEBHELPER#")
    assert "root:wlanpi " not in text
    assert 'root:wlanpi"' not in text


def test_postrm_keeps_system_user_on_purge() -> None:
    # Per Debian practice, dynamically allocated system users are left on purge
    # so UID reuse cannot silently inherit orphaned files.
    text = POSTRM_FILE.read_text()
    assert "deluser" not in text
    assert "delgroup" not in text
    assert "userdel" not in text
