"""
Shared on-device storage for captured pcapng files.

Both the streaming tools (capture_scan/capture_observe, which tee their raw
bytes to a file for verification) and the non-streaming file tools
(start_pcap_file et al.) write pcapng files into one managed directory
(``Settings.PCAP_CAPTURE_DIR``) using one naming convention, so a file written
by either family is discoverable and fetchable by the same helpers. This module
is the single home for that directory, the filename scheme, and the
path-confinement check — kept here (not in a tools module) so both tool modules
can import it without a circular dependency.

When ``PCAP_CAPTURE_DIR`` is left at its default (``/tmp/wlanpi-mcp/captures``)
and that path is not writable by the current user (for example, stdio mode
invoked by a user other than ``wlanpi-mcp``), storage falls back to a private
per-user directory. Captures written there are accessible to that stdio session
via ``fetch_pcap_file`` and ``list_pcap_files``, but are not served by the HTTP
daemon's ``/pcap/`` download tickets (those tickets live in memory inside the
HTTP daemon running as ``wlanpi-mcp``). An explicit ``PCAP_CAPTURE_DIR``
override is always honored without fallback.
"""

import logging
import os
import re
import stat
import tempfile
import time
from pathlib import Path
from typing import Any

from wlanpi_mcp.config import DEFAULT_PCAP_CAPTURE_DIR, get_settings

log = logging.getLogger(__name__)

#: Filenames are ``capture-<stamp>-<safe capture id>.pcapng``. The stamp carries
#: no '-', so the capture id is the whole third '-'-delimited field and can be
#: recovered from the name after the in-memory registry is gone.
_SAFE_RE = re.compile(r"[^A-Za-z0-9_]+")

_warned_fallback_capture_dir = False


def file_size(path: str) -> int:
    """Return the size of the file at path in bytes, or 0 if unreadable."""
    try:
        return os.path.getsize(path)
    except OSError:
        return 0


def _is_dir_writable(path: str) -> bool:
    """Return True if path exists and is writable, or its nearest ancestor is."""
    current = Path(path)
    while True:
        try:
            st = os.stat(current)
        except PermissionError:
            return False
        except FileNotFoundError:
            parent = current.parent
            if parent == current:
                return False
            current = parent
            continue
        except OSError:
            return False
        return stat.S_ISDIR(st.st_mode) and os.access(current, os.W_OK | os.X_OK)


def _fallback_capture_dir() -> str:
    """Return a private per-user capture directory for non-daemon invocations."""
    runtime_dir = os.environ.get("XDG_RUNTIME_DIR")
    if runtime_dir and _is_dir_writable(runtime_dir):
        return os.path.join(runtime_dir, "wlanpi-mcp", "captures")
    return os.path.join(tempfile.gettempdir(), f"wlanpi-mcp-{os.getuid()}", "captures")


def capture_dir() -> str:
    """Return the resolved managed capture directory path."""
    global _warned_fallback_capture_dir
    settings = get_settings()
    configured = settings.PCAP_CAPTURE_DIR
    fields_set: set[str] = getattr(settings, "model_fields_set", set())
    if "PCAP_CAPTURE_DIR" in fields_set or configured != DEFAULT_PCAP_CAPTURE_DIR:
        return os.path.realpath(configured)
    if _is_dir_writable(configured):
        return os.path.realpath(configured)
    fallback = _fallback_capture_dir()
    if not _warned_fallback_capture_dir:
        _warned_fallback_capture_dir = True
        log.warning(
            "Default capture directory %s is not writable; using per-user "
            "directory %s instead (set PCAP_CAPTURE_DIR to override).",
            configured,
            fallback,
        )
    return os.path.realpath(fallback)


def within_capture_dir(path: str) -> bool:
    """Return True if the given path resolves inside the managed capture directory."""
    base = capture_dir()
    resolved = os.path.realpath(path)
    return resolved == base or resolved.startswith(base + os.sep)


def safe_component(value: str) -> str:
    """Render a capture id filesystem-safely for use in a filename."""
    return _SAFE_RE.sub("_", value) or "capture"


def capture_filename(capture_id: str) -> str:
    """Return a timestamped, capture-id-keyed pcapng filename."""
    stamp = time.strftime("%Y%m%dT%H%M%S")
    return f"capture-{stamp}-{safe_component(capture_id)}.pcapng"


def session_from_filename(name: str) -> str:
    """Recover the capture id from a ``capture-<stamp>-<id>.pcapng`` filename."""
    base = name[: -len(".pcapng")] if name.endswith(".pcapng") else name
    parts = base.split("-", 2)  # "capture", stamp, safe-capture-id
    return parts[2] if len(parts) == 3 else base


def open_capture_file(capture_id: str) -> tuple[str, Any]:
    """
    Create the capture dir and open a new unbuffered pcapng file for writing.

    Unbuffered so a fetch mid-capture sees the bytes written so far. Returns
    ``(path, fileobj)``.
    """
    directory = capture_dir()
    os.makedirs(directory, mode=0o700, exist_ok=True)
    path = os.path.join(directory, capture_filename(capture_id))
    return path, open(path, "wb", buffering=0)


def try_open_capture_file(capture_id: str) -> tuple[str | None, Any]:
    """
    Best-effort :func:`open_capture_file`: never raises.

    Returns ``(path, fileobj)`` on success, ``(None, None)`` if the file could
    not be opened, so a storage problem never breaks a live capture.
    """
    try:
        return open_capture_file(capture_id)
    except OSError:
        return None, None
