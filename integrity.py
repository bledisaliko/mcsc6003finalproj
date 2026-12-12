"""File integrity primitives for FileSecure.

Provides SHA-256 hashing and constant-time verification for original
file contents. Hashes are computed over plaintext file bytes and compared
after authenticated decryption to detect corruption or substitution.
"""
from __future__ import annotations

import hashlib
import hmac
from pathlib import Path

CHUNK_SIZE = 1024 * 1024  # 1 MiB


class IntegrityError(Exception):
    """Raised when integrity verification fails."""


def sha256_bytes(data: bytes) -> str:
    """Return the SHA-256 hex digest of bytes."""
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError("data must be bytes")
    return hashlib.sha256(bytes(data)).hexdigest()


def sha256_file(path: str | Path, chunk_size: int = CHUNK_SIZE) -> str:
    """Return the SHA-256 hex digest of a file, read in chunks."""
    if chunk_size <= 0:
        raise ValueError("chunk_size must be positive")
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        while True:
            chunk = handle.read(chunk_size)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def verify_sha256_bytes(data: bytes, expected_hex: str) -> bool:
    """Check data against an expected SHA-256 hex digest in constant time."""
    actual = sha256_bytes(data)
    return hmac.compare_digest(actual, _normalize_hex(expected_hex))


def verify_sha256_file(path: str | Path, expected_hex: str) -> bool:
    """Check a file against an expected SHA-256 hex digest in constant time."""
    actual = sha256_file(path)
    return hmac.compare_digest(actual, _normalize_hex(expected_hex))


def _normalize_hex(value: str) -> str:
    if not isinstance(value, str):
        raise TypeError("expected digest must be a hex string")
    normalized = value.strip().lower()
    if len(normalized) != 64:
        raise ValueError("SHA-256 hex digest must be 64 characters")
    int(normalized, 16)  # validate hex
    return normalized
