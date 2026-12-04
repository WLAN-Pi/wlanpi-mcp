"""Per-issuer OAuth credential store with strict 0700/0600 file permissions."""

import json
import os
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

#: Preseeded first-party public client ID for the WLAN Pi MCP CLI.
DEFAULT_CLIENT_ID = "wlanpi-mcp-cli"


def _normalize_issuer(issuer: str) -> str:
    return issuer.strip().rstrip("/")


def default_credentials_path() -> Path:
    """Return ``$XDG_CONFIG_HOME/wlanpi-mcp/credentials.json`` (or ``~/.config``)."""
    xdg = os.environ.get("XDG_CONFIG_HOME", "").strip()
    base = Path(xdg) if xdg else Path.home() / ".config"
    return base / "wlanpi-mcp" / "credentials.json"


@dataclass(frozen=True)
class StoredCredentials:
    """OAuth 2.1 tokens stored for a single WLAN Pi authorization server issuer."""

    issuer: str
    access_token: str
    refresh_token: str
    expires_at: float
    client_id: str = DEFAULT_CLIENT_ID
    scope: str = "wlanpi"
    token_type: str = "Bearer"

    def is_expiring(
        self, margin_seconds: float = 60.0, now: float | None = None
    ) -> bool:
        """Return True when the access token is expired or within ``margin_seconds``."""
        current = time.time() if now is None else now
        return current >= self.expires_at - margin_seconds

    def to_dict(self) -> dict[str, Any]:
        """Serialize credentials (excluding the issuer key) for JSON storage."""
        return {
            "access_token": self.access_token,
            "refresh_token": self.refresh_token,
            "expires_at": self.expires_at,
            "client_id": self.client_id,
            "scope": self.scope,
            "token_type": self.token_type,
        }

    @classmethod
    def from_dict(cls, issuer: str, data: dict[str, Any]) -> "StoredCredentials":
        """Construct ``StoredCredentials`` from a decoded JSON object."""
        return cls(
            issuer=_normalize_issuer(issuer),
            access_token=str(data["access_token"]),
            refresh_token=str(data["refresh_token"]),
            expires_at=float(data["expires_at"]),
            client_id=str(data.get("client_id", DEFAULT_CLIENT_ID)),
            scope=str(data.get("scope", "wlanpi")),
            token_type=str(data.get("token_type", "Bearer")),
        )


class CredentialStore:
    """JSON file store for OAuth credentials keyed per authorization server issuer.

    Creates the parent directory with mode ``0700`` and writes updates via
    ``tempfile.mkstemp`` (mode ``0600`` from creation) followed by atomic
    ``os.replace`` so credentials never exist on disk with wider permissions.
    """

    def __init__(self, path: Path | None = None) -> None:
        """Initialize the store at ``path``, or the XDG default when omitted."""
        self._path = path

    @property
    def path(self) -> Path:
        """Return the resolved path to ``credentials.json``."""
        return self._path if self._path is not None else default_credentials_path()

    def load_all(self) -> dict[str, StoredCredentials]:
        """Load all stored credentials keyed by normalized issuer URL."""
        target = self.path
        if not target.is_file():
            return {}
        try:
            raw = json.loads(target.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}
        if not isinstance(raw, dict):
            return {}
        result: dict[str, StoredCredentials] = {}
        for issuer, entry in raw.items():
            if not isinstance(issuer, str) or not isinstance(entry, dict):
                continue
            try:
                creds = StoredCredentials.from_dict(issuer, entry)
            except (KeyError, TypeError, ValueError):
                continue
            result[creds.issuer] = creds
        return result

    def load(self, issuer: str) -> StoredCredentials | None:
        """Return stored credentials for ``issuer``, or None if absent."""
        return self.load_all().get(_normalize_issuer(issuer))

    def save(self, credentials: StoredCredentials) -> Path:
        """Persist ``credentials`` atomically with 0700 dir and 0600 file modes."""
        entries = self.load_all()
        normalized = _normalize_issuer(credentials.issuer)
        entries[normalized] = StoredCredentials(
            issuer=normalized,
            access_token=credentials.access_token,
            refresh_token=credentials.refresh_token,
            expires_at=credentials.expires_at,
            client_id=credentials.client_id,
            scope=credentials.scope,
            token_type=credentials.token_type,
        )
        return self._write_all(entries)

    def delete(self, issuer: str) -> bool:
        """Remove credentials for ``issuer``; returns True if an entry existed."""
        entries = self.load_all()
        normalized = _normalize_issuer(issuer)
        if normalized not in entries:
            return False
        del entries[normalized]
        if not entries:
            try:
                self.path.unlink()
            except FileNotFoundError:
                pass
            return True
        self._write_all(entries)
        return True

    def _write_all(self, entries: dict[str, StoredCredentials]) -> Path:
        target = self.path
        parent = target.parent
        parent.mkdir(parents=True, exist_ok=True)
        os.chmod(parent, 0o700)

        payload = {issuer: creds.to_dict() for issuer, creds in sorted(entries.items())}
        encoded = json.dumps(payload, indent=2, sort_keys=True) + "\n"

        fd, tmp_name = tempfile.mkstemp(
            dir=str(parent),
            prefix=".credentials.",
            suffix=".tmp",
        )
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(encoded)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_name, target)
        except Exception:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise
        return target
