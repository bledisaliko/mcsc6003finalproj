"""Secure file service for FileSecure.

Orchestrates validation, authorization, encryption, integrity hashing,
key wrapping, storage, and audit logging. This module is the service layer
used by the GUI/integration layer; it never trusts GUI-supplied identity.

Dependencies are injected so the module can be tested with mocks and later
wired to Bilgehan's auth/RBAC/validation and Bledar's DB/storage/audit.

Audit policy (added during final integration, Bledar, 2026-12-12)
-----------------------------------------------------------------
Accountability is a project objective, so a *successful* upload, download or
delete must be recorded before it takes effect for the user:

- upload: if the success record cannot be written, the stored ciphertext and
  metadata are rolled back and ``AuditUnavailable`` is raised;
- download: the success record is written before plaintext is released; if
  it fails, nothing is written to the destination;
- delete: metadata is removed, then the success record is written; if that
  fails, the metadata is restored (ciphertext was not yet touched).

Records describing a failure or denial are best effort: the caller is already
receiving an error, and raising a second error would hide the original one.
Those audit-write failures, and any cleanup failure, are logged with
non-sensitive identifiers only (never keys, tokens or file contents).
"""
from __future__ import annotations

import logging
import os
import secrets
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

from crypto import (
    DecryptionError,
    KeyWrapError,
    build_aad,
    decrypt_bytes,
    encrypt_bytes,
    generate_key,
    unwrap_key,
    wrap_key,
)
import rbac
from integrity import sha256_bytes

_log = logging.getLogger(__name__)


class ServiceError(Exception):
    """Base error for service operations."""


class AuthError(ServiceError):
    """Authentication/session failure."""


class PermissionDenied(ServiceError):
    """Authorization failure."""


class ValidationError(ServiceError):
    """Input validation failure."""


class NotFoundError(ServiceError):
    """Requested file/record not found."""


class StorageError(ServiceError):
    """Storage/database failure."""


class IntegrityFailure(ServiceError):
    """Integrity or authenticity verification failure."""


class AuditUnavailable(StorageError):
    """A mandatory audit record could not be written, so the operation was not completed."""


class AuthService(Protocol):
    def require_permission(self, session_token: str, action: str, file_id: str | None = None) -> Any:
        """Validate session and enforce permission; return trusted context."""


class ValidatorService(Protocol):
    def validate_file(self, filename: str, size: int, file_type: str) -> None:
        """Raise ValidationError if upload input is not allowed."""


class StorageService(Protocol):
    def save_ciphertext(self, storage_id: str, ciphertext: bytes) -> None: ...

    def read_ciphertext(self, storage_id: str) -> bytes: ...

    def delete_ciphertext(self, storage_id: str) -> None: ...


class FileRecordStore(Protocol):
    def create_file_record(self, record: dict[str, Any]) -> None: ...

    def get_file_record(self, file_id: str) -> dict[str, Any] | None: ...

    def list_file_records(self, *, user_id: str | None = None) -> list[dict[str, Any]]: ...

    def delete_file_record(self, file_id: str) -> None: ...


class AuditService(Protocol):
    def record_event(
        self,
        actor_id: str | None,
        action: str,
        outcome: str,
        file_id: str | None = None,
        details: str | None = None,
    ) -> None: ...


@dataclass
class SessionContext:
    """Minimal trusted context expected from auth.require_permission.

    Real integration should provide a compatible object/dict adapter.
    `kek` is a per-session key-encryption key held only in memory.
    """

    user_id: str
    role: str
    kek: bytes | None = None


def _ctx_get(ctx: Any, name: str, default: Any = None) -> Any:
    if isinstance(ctx, dict):
        return ctx.get(name, default)
    return getattr(ctx, name, default)


def _normalize_ctx(ctx: Any) -> SessionContext:
    user_id = _ctx_get(ctx, "user_id")
    role = _ctx_get(ctx, "role")
    kek = _ctx_get(ctx, "kek")
    if not user_id or not role:
        raise AuthError("invalid session context")
    return SessionContext(user_id=str(user_id), role=str(role), kek=kek)


def _require_kek(ctx: SessionContext) -> bytes:
    if not isinstance(ctx.kek, (bytes, bytearray)) or len(ctx.kek) != 32:
        raise AuthError("session key material unavailable")
    return bytes(ctx.kek)


def _safe_filename(name: str) -> str:
    # Defense-in-depth; Bilgehan's validator is the primary policy check.
    base = Path(name).name
    if not base or base in {".", ".."}:
        raise ValidationError("invalid filename")
    if "/" in name or "\\" in name or "\x00" in name:
        raise ValidationError("invalid filename")
    return base


def _new_id(prefix: str) -> str:
    return f"{prefix}_{secrets.token_hex(16)}"


class FileService:
    def __init__(
        self,
        *,
        auth: AuthService,
        validator: ValidatorService,
        storage: StorageService,
        store: FileRecordStore,
        audit: AuditService,
    ) -> None:
        self.auth = auth
        self.validator = validator
        self.storage = storage
        self.store = store
        self.audit = audit

    def _audit(
        self,
        actor_id: str | None,
        action: str,
        outcome: str,
        file_id: str | None = None,
        details: str | None = None,
    ) -> bool:
        """Best-effort audit write, used for failure/denial records and listings.

        Never raises (that would mask the error being reported), but a failed
        write is logged so operators can see that the audit trail has a gap.
        Returns True if the record was written.
        """
        try:
            self.audit.record_event(actor_id, action, outcome, file_id=file_id, details=details)
            return True
        except Exception as exc:
            _log.error("audit write failed (action=%s outcome=%s error=%s)",
                       action, outcome, type(exc).__name__)
            return False

    def _audit_required(self, actor_id: str, action: str, file_id: str) -> None:
        """Write the success record for a protected operation or raise AuditUnavailable.

        Callers invoke this *before* the operation becomes visible (plaintext
        released, upload kept, metadata deletion kept), so the system fails
        closed instead of performing an unrecorded action.
        """
        if not self._audit(actor_id, action, "success", file_id=file_id):
            raise AuditUnavailable("the operation could not be recorded in the audit log")

    def _discard_ciphertext(self, storage_id: str) -> bool:
        """Delete a vault blob during cleanup; log instead of raising on failure.

        Only service-generated storage ids reach this method. A blob left
        behind is undecryptable once its metadata (wrapped DEK) is gone.
        """
        try:
            self.storage.delete_ciphertext(storage_id)
            return True
        except Exception as exc:
            _log.warning("vault cleanup failed; orphaned ciphertext %s (%s)",
                         storage_id, type(exc).__name__)
            return False

    def upload_file(self, session_token: str, source_path: str) -> dict[str, Any]:
        ctx = None
        file_id = _new_id("file")
        storage_id = _new_id("blob")
        try:
            ctx = _normalize_ctx(self.auth.require_permission(session_token, "upload"))
            kek = _require_kek(ctx)
            path = Path(source_path)
            if not path.is_file():
                raise ValidationError("source file not found")
            data = path.read_bytes()
            filename = _safe_filename(path.name)
            file_type = path.suffix.lower().lstrip(".") or "bin"
            self.validator.validate_file(filename, len(data), file_type)

            digest = sha256_bytes(data)
            dek = generate_key()
            aad = build_aad(
                file_id=file_id,
                owner_id=ctx.user_id,
                original_name=filename,
                storage_id=storage_id,
            )
            blob = encrypt_bytes(data, dek, aad=aad)
            wrapped = wrap_key(dek, kek, aad=aad)

            record = {
                "file_id": file_id,
                "storage_id": storage_id,
                "owner_id": ctx.user_id,
                "original_name": filename,
                "file_type": file_type,
                "size": len(data),
                "sha256": digest,
                "enc_nonce": blob.nonce,
                "wrapped_dek": wrapped.wrapped_dek,
                "wrap_nonce": wrapped.nonce,
                "key_version": 1,
                "aad_version": 1,
            }

            # Store ciphertext then metadata. If the metadata insert fails, the
            # blob is removed again (compensating action) so the vault does not
            # keep ciphertext that no record points to.
            self.storage.save_ciphertext(storage_id, blob.ciphertext)
            try:
                self.store.create_file_record(record)
            except Exception as exc:
                if not self._discard_ciphertext(storage_id):
                    self._audit(ctx.user_id, "upload", "cleanup_failure", file_id=file_id,
                                details=f"orphan={storage_id}")
                raise StorageError("failed to store file metadata") from exc

            try:
                self._audit_required(ctx.user_id, "upload", file_id)
            except AuditUnavailable:
                # Fail closed: an upload that cannot be audited is rolled back.
                self._rollback_upload(file_id, storage_id)
                raise
            # Never return secrets or wrapped key material.
            return {
                "file_id": file_id,
                "original_name": filename,
                "size": len(data),
                "sha256": digest,
                "owner_id": ctx.user_id,
            }
        except (AuthError, PermissionDenied, ValidationError, NotFoundError, IntegrityFailure) as exc:
            self._audit(_ctx_get(ctx, "user_id"), "upload", "failure", file_id=file_id, details=type(exc).__name__)
            raise
        except (DecryptionError, KeyWrapError) as exc:
            self._audit(_ctx_get(ctx, "user_id"), "upload", "failure", file_id=file_id, details="CryptoError")
            raise ServiceError("secure file operation failed") from exc
        except StorageError as exc:
            self._audit(_ctx_get(ctx, "user_id"), "upload", "failure", file_id=file_id, details="StorageError")
            raise
        except Exception as exc:
            self._audit(_ctx_get(ctx, "user_id"), "upload", "failure", file_id=file_id, details="UnexpectedError")
            raise ServiceError("upload failed") from exc

    def _rollback_upload(self, file_id: str, storage_id: str) -> None:
        """Undo a stored upload (metadata first, then ciphertext); log any leftover."""
        try:
            self.store.delete_file_record(file_id)
        except Exception as exc:
            _log.error("upload rollback could not remove metadata for %s (%s)",
                       file_id, type(exc).__name__)
        self._discard_ciphertext(storage_id)

    def list_files(self, session_token: str) -> list[dict[str, Any]]:
        ctx = _normalize_ctx(self.auth.require_permission(session_token, "list"))
        # Integration fix (Bledar, 2026-12-12): roles whose 'list' scope is ANY
        # in rbac.PERMISSIONS (Admin, Auditor) see every record's metadata, as
        # documented in auth_access_control.md section 10. Others stay owner-only.
        owner_filter = None if rbac.can_view_all_files(ctx.role) else ctx.user_id
        records = self.store.list_file_records(user_id=owner_filter)
        visible: list[dict[str, Any]] = []
        for record in records:
            # Defense-in-depth: only expose owner-owned records unless a real
            # RBAC policy explicitly allows broader visibility.
            if str(record.get("owner_id")) != ctx.user_id and ctx.role not in {"admin", "auditor"}:
                continue
            visible.append(
                {
                    "file_id": record.get("file_id"),
                    "original_name": record.get("original_name"),
                    "size": record.get("size"),
                    "owner_id": record.get("owner_id"),
                    "file_type": record.get("file_type"),
                    "created_at": record.get("created_at"),
                }
            )
        self._audit(ctx.user_id, "list", "success")
        return visible

    def download_file(self, session_token: str, file_id: str, destination_path: str) -> str:
        ctx = None
        try:
            ctx = _normalize_ctx(self.auth.require_permission(session_token, "download", file_id=file_id))
            kek = _require_kek(ctx)
            record = self.store.get_file_record(file_id)
            if not record:
                raise NotFoundError("file not found")

            storage_id = str(record["storage_id"])
            owner_id = str(record["owner_id"])
            original_name = str(record["original_name"])
            ciphertext = self.storage.read_ciphertext(storage_id)
            aad = build_aad(
                file_id=str(record["file_id"]),
                owner_id=owner_id,
                original_name=original_name,
                storage_id=storage_id,
            )

            dek = unwrap_key(record["wrap_nonce"], record["wrapped_dek"], kek, aad=aad)
            plaintext = decrypt_bytes(record["enc_nonce"], ciphertext, dek, aad=aad)

            expected_hash = str(record["sha256"])
            actual_hash = sha256_bytes(plaintext)
            # Constant-time comparison for hash values.
            if not secrets.compare_digest(actual_hash, expected_hash.lower()):
                self._audit(ctx.user_id, "download", "integrity_failure", file_id=file_id)
                raise IntegrityFailure("integrity verification failed")

            dest = Path(destination_path)
            if dest.exists() and dest.is_dir():
                raise ValidationError("destination must be a file path")
            if dest.parent and not dest.parent.exists():
                raise ValidationError("destination directory does not exist")

            # Record the release before it happens: if the audit log is
            # unavailable, the verified plaintext is not written (fail closed).
            self._audit_required(ctx.user_id, "download", file_id)

            # Write only after all checks pass. A temporary file + os.replace
            # avoids a half-written destination; the temp file is removed if
            # the write fails so no partial plaintext is left behind.
            tmp = dest.with_suffix(dest.suffix + ".tmp")
            try:
                tmp.write_bytes(plaintext)
                os.replace(tmp, dest)
            except OSError:
                tmp.unlink(missing_ok=True)
                raise
            return str(dest)
        except (AuthError, PermissionDenied, ValidationError, NotFoundError) as exc:
            self._audit(_ctx_get(ctx, "user_id"), "download", "failure", file_id=file_id, details=type(exc).__name__)
            raise
        except (DecryptionError, KeyWrapError) as exc:
            self._audit(_ctx_get(ctx, "user_id"), "download", "integrity_failure", file_id=file_id)
            # Do not expose internal crypto details or plaintext.
            raise IntegrityFailure("file integrity/authenticity check failed") from exc
        except IntegrityFailure:
            raise
        except StorageError as exc:
            self._audit(_ctx_get(ctx, "user_id"), "download", "failure", file_id=file_id, details="StorageError")
            raise
        except Exception as exc:
            self._audit(_ctx_get(ctx, "user_id"), "download", "failure", file_id=file_id, details="UnexpectedError")
            raise ServiceError("download failed") from exc

    def delete_file(self, session_token: str, file_id: str) -> None:
        ctx = None
        try:
            ctx = _normalize_ctx(self.auth.require_permission(session_token, "delete", file_id=file_id))
            record = self.store.get_file_record(file_id)
            if not record:
                raise NotFoundError("file not found")
            storage_id = str(record["storage_id"])
            # Delete metadata and ciphertext. Not forensic secure erasure.
            # Removing the metadata also removes the wrapped DEK, so the
            # ciphertext is unreadable from this point on.
            self.store.delete_file_record(file_id)
            try:
                self._audit_required(ctx.user_id, "delete", file_id)
            except AuditUnavailable:
                # Fail closed: restore the metadata (the ciphertext has not
                # been touched yet) so nothing is deleted without a record.
                try:
                    self.store.create_file_record(record)
                except Exception as exc:
                    _log.error("could not restore metadata for %s after audit failure (%s)",
                               file_id, type(exc).__name__)
                raise
            if not self._discard_ciphertext(storage_id):
                self._audit(ctx.user_id, "delete", "cleanup_failure", file_id=file_id,
                            details=f"orphan={storage_id}")
        except (AuthError, PermissionDenied, NotFoundError) as exc:
            self._audit(_ctx_get(ctx, "user_id"), "delete", "failure", file_id=file_id, details=type(exc).__name__)
            raise
        except StorageError as exc:
            self._audit(_ctx_get(ctx, "user_id"), "delete", "failure", file_id=file_id, details="StorageError")
            raise
        except Exception as exc:
            self._audit(_ctx_get(ctx, "user_id"), "delete", "failure", file_id=file_id, details="UnexpectedError")
            raise ServiceError("delete failed") from exc
