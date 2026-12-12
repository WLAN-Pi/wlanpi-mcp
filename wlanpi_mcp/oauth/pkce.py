"""PKCE (RFC 7636 S256) and state generation helpers for OAuth 2.1."""

import base64
import hashlib
import secrets


def generate_code_verifier(nbytes: int = 32) -> str:
    """Return a cryptographically random PKCE code verifier (RFC 7636)."""
    return secrets.token_urlsafe(nbytes)


def compute_code_challenge(verifier: str) -> str:
    """Compute the RFC 7636 S256 code challenge for ``verifier``."""
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def generate_pkce_pair(nbytes: int = 32) -> tuple[str, str]:
    """Return a fresh ``(code_verifier, code_challenge)`` pair using S256."""
    verifier = generate_code_verifier(nbytes=nbytes)
    return verifier, compute_code_challenge(verifier)


def generate_state(nbytes: int = 32) -> str:
    """Return a cryptographically random OAuth ``state`` value."""
    return secrets.token_urlsafe(nbytes)
