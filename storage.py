"""Encrypted vault storage for FileSecure (storage layer).

Implements the ``file_service.StorageService`` protocol. The vault holds
ciphertext blobs only (AES-GCM output from ``crypto.encrypt_bytes``); it
never sees plaintext or keys.

- Blobs are named by the service-generated ``storage_id`` (``blob_<32 hex>``),
  never by a user-supplied filename.
- Every path goes through ``validation.safe_vault_path``, which rejects any
  id that is not service-shaped and any path that resolves outside the vault.
- Writes are atomic (temporary file + ``os.replace``) so a crash cannot leave
  a half-written blob under the final name.
- Deletion removes the file; it is not forensic secure erasure.
"""

from __future__ import annotations

import os
import secrets
from pathlib import Path

from file_service import StorageError, ValidationError
from validation import safe_vault_path


class Vault:
    """Ciphertext-only blob store inside the vault directory."""

    def __init__(self, vault_dir: str | Path) -> None:
        self.vault_dir = Path(vault_dir)
        self.vault_dir.mkdir(parents=True, exist_ok=True)

    def path_for(self, storage_id: str) -> Path:
        try:
            return safe_vault_path(self.vault_dir, storage_id)
        except ValidationError as exc:
            raise StorageError("invalid storage identifier") from exc

    def save_ciphertext(self, storage_id: str, ciphertext: bytes) -> None:
        """Write a new blob atomically; refuse to overwrite an existing id."""
        if not isinstance(ciphertext, (bytes, bytearray)):
            raise StorageError("ciphertext must be bytes")
        final = self.path_for(storage_id)
        if final.exists():
            raise StorageError("storage identifier already in use")
        tmp = final.with_name(f".{final.name}.{secrets.token_hex(4)}.tmp")
        try:
            with open(tmp, "xb") as handle:
                handle.write(bytes(ciphertext))
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp, final)
        except OSError as exc:
            try:
                tmp.unlink(missing_ok=True)
            except OSError:
                pass
            raise StorageError("could not write to the vault") from exc

    def read_ciphertext(self, storage_id: str) -> bytes:
        path = self.path_for(storage_id)
        try:
            return path.read_bytes()
        except FileNotFoundError as exc:
            raise StorageError("stored file is missing from the vault") from exc
        except OSError as exc:
            raise StorageError("could not read from the vault") from exc

    def delete_ciphertext(self, storage_id: str) -> None:
        path = self.path_for(storage_id)
        try:
            path.unlink(missing_ok=True)
        except OSError as exc:
            raise StorageError("could not delete from the vault") from exc

    def exists(self, storage_id: str) -> bool:
        return self.path_for(storage_id).is_file()
