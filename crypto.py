"""Cryptographic primitives for FileSecure.

Provides AES-256-GCM authenticated encryption for file data and
envelope encryption for per-file data-encryption keys (DEKs).
All randomness comes from the OS CSPRNG via os.urandom.

This module contains no storage, database, or GUI logic.
"""
from __future__ import annotations

import os
from dataclasses import dataclass

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# Constants
KEY_SIZE = 32  # 256-bit
NONCE_SIZE = 12  # 96-bit, recommended for AES-GCM
AAD_VERSION = b"FileSecureAADv1"


class CryptoError(Exception):
    """Base error for cryptographic operations."""


class DecryptionError(CryptoError):
    """Raised when decryption or authentication fails."""


class KeyWrapError(CryptoError):
    """Raised when key wrapping/unwrapping fails."""


@dataclass(frozen=True)
class EncryptedBlob:
    """Ciphertext bundle for a file payload."""

    nonce: bytes
    ciphertext: bytes  # AES-GCM output: ciphertext || tag


@dataclass(frozen=True)
class WrappedKey:
    """Envelope-encrypted DEK bundle."""

    nonce: bytes
    wrapped_dek: bytes  # AES-GCM output: wrapped key || tag


def generate_key() -> bytes:
    """Generate a cryptographically secure random 256-bit key."""
    return os.urandom(KEY_SIZE)


def generate_nonce() -> bytes:
    """Generate a cryptographically secure random 96-bit nonce."""
    return os.urandom(NONCE_SIZE)


def _validate_key(key: bytes, name: str = "key") -> None:
    if not isinstance(key, (bytes, bytearray)) or len(key) != KEY_SIZE:
        raise CryptoError(f"{name} must be {KEY_SIZE} bytes")


def _validate_nonce(nonce: bytes) -> None:
    if not isinstance(nonce, (bytes, bytearray)) or len(nonce) != NONCE_SIZE:
        raise CryptoError(f"nonce must be {NONCE_SIZE} bytes")


def build_aad(
    *,
    file_id: str,
    owner_id: str,
    original_name: str,
    storage_id: str,
    version: bytes = AAD_VERSION,
) -> bytes:
    """Build canonical associated data bound to file identity/metadata.

    Binding AAD to AES-GCM ensures decryption fails if metadata used for
    file identification/substitution is altered.
    """
    parts = [version, file_id, owner_id, original_name, storage_id]
    if any(part is None for part in parts):
        raise CryptoError("AAD components must not be None")
    # Length-prefix fields to avoid ambiguous concatenation.
    encoded: list[bytes] = []
    for part in parts:
        value = part if isinstance(part, (bytes, bytearray)) else str(part).encode("utf-8")
        encoded.append(len(value).to_bytes(4, "big"))
        encoded.append(bytes(value))
    return b"".join(encoded)


def encrypt_bytes(plaintext: bytes, key: bytes, aad: bytes = b"") -> EncryptedBlob:
    """Encrypt plaintext with AES-256-GCM.

    Returns an EncryptedBlob containing a fresh nonce and ciphertext.
    The GCM authentication tag is appended to ciphertext by cryptography.
    """
    if not isinstance(plaintext, (bytes, bytearray)):
        raise CryptoError("plaintext must be bytes")
    _validate_key(key)
    if not isinstance(aad, (bytes, bytearray)):
        raise CryptoError("aad must be bytes")
    nonce = generate_nonce()
    ciphertext = AESGCM(bytes(key)).encrypt(nonce, bytes(plaintext), bytes(aad))
    return EncryptedBlob(nonce=nonce, ciphertext=ciphertext)


def decrypt_bytes(nonce: bytes, ciphertext: bytes, key: bytes, aad: bytes = b"") -> bytes:
    """Decrypt AES-256-GCM ciphertext and verify authenticity.

    Raises DecryptionError on wrong key, wrong AAD, tampered ciphertext,
    or malformed inputs. Never returns partial/unauthenticated plaintext.
    """
    _validate_key(key)
    _validate_nonce(nonce)
    if not isinstance(ciphertext, (bytes, bytearray)):
        raise DecryptionError("ciphertext must be bytes")
    if not isinstance(aad, (bytes, bytearray)):
        raise DecryptionError("aad must be bytes")
    try:
        return AESGCM(bytes(key)).decrypt(bytes(nonce), bytes(ciphertext), bytes(aad))
    except (InvalidTag, ValueError, TypeError) as exc:
        # InvalidTag covers wrong key/AAD/tampering; ValueError covers bad lengths.
        raise DecryptionError("decryption failed: authentication check failed") from exc


def wrap_key(dek: bytes, kek: bytes, aad: bytes = b"") -> WrappedKey:
    """Wrap (encrypt) a DEK with a KEK using AES-256-GCM.

    The KEK is expected to come from an agreed key-management mechanism
    (e.g. password-derived per-user KEK held only in session memory).
    """
    _validate_key(dek, "dek")
    _validate_key(kek, "kek")
    if not isinstance(aad, (bytes, bytearray)):
        raise CryptoError("aad must be bytes")
    nonce = generate_nonce()
    wrapped = AESGCM(bytes(kek)).encrypt(nonce, bytes(dek), bytes(aad))
    return WrappedKey(nonce=nonce, wrapped_dek=wrapped)


def unwrap_key(nonce: bytes, wrapped_dek: bytes, kek: bytes, aad: bytes = b"") -> bytes:
    """Unwrap (decrypt) a DEK with a KEK.

    Raises KeyWrapError on authentication failure. The unwrapped DEK must
    only be held in memory for the duration of the operation.
    """
    _validate_key(kek, "kek")
    _validate_nonce(nonce)
    if not isinstance(wrapped_dek, (bytes, bytearray)):
        raise KeyWrapError("wrapped_dek must be bytes")
    if not isinstance(aad, (bytes, bytearray)):
        raise KeyWrapError("aad must be bytes")
    try:
        dek = AESGCM(bytes(kek)).decrypt(bytes(nonce), bytes(wrapped_dek), bytes(aad))
    except (InvalidTag, ValueError, TypeError) as exc:
        raise KeyWrapError("key unwrap failed: authentication check failed") from exc
    if len(dek) != KEY_SIZE:
        raise KeyWrapError("unwrapped key has invalid length")
    return dek
