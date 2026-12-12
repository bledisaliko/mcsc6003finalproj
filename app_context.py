"""Composition root and GUI-facing facade for FileSecure.

``build_app`` wires the team's modules together:

    Database (users, files, audit rows)  -> auth.UserStore, FileRecordStore
    Vault (ciphertext blobs)             -> file_service.StorageService
    AuditLog (HMAC chain)                -> record_event for auth + file service
    AuthService (Bilgehan)               -> sessions, RBAC, KEK
    FileService (Dumith)                 -> encrypt / verify / store

``FileSecureApp`` is the only object the GUI talks to. Every method that
touches protected data takes the session token and goes through
``AuthService.require_permission`` (directly or inside FileService), so the
GUI never makes an authoritative security decision. Methods here only add
presentation data (owner usernames, last verification result) to results
the backend has already authorized.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

import rbac
import validation
from audit import AuditLog, ChainStatus
from auth import AuthService, KdfParams, owner_lookup_from_store, safe_error_message
from config import AppPaths, ensure_paths
from database import Database
from file_service import AuditUnavailable, FileService
from storage import Vault


@dataclass
class FileSecureApp:
    """Facade used by the GUI; every protected method takes the session token."""

    paths: AppPaths
    db: Database
    vault: Vault
    audit: AuditLog
    auth: AuthService
    files: FileService

    # ------------------------------------------------------------ first run
    def needs_admin_bootstrap(self) -> bool:
        return self.db.count_users(rbac.Role.ADMIN.value) == 0

    def bootstrap_admin(self, username: str, password: str) -> dict[str, Any]:
        return self.auth.bootstrap_admin(username, password)

    # -------------------------------------------------------- auth pass-through
    def register(self, username: str, password: str) -> dict[str, Any]:
        return self.auth.register(username, password)

    def login(self, username: str, password: str) -> str:
        return self.auth.login(username, password)

    def logout(self, token: str) -> bool:
        return self.auth.logout(token)

    def session_info(self, token: str) -> dict[str, Any]:
        """Validated identity + role, and which screens the role may use (display only)."""
        info = self.auth.validate_session(token)
        role = info["role"]
        info["can"] = {a.value: rbac.scope_for(role, a) is not None for a in rbac.Action}
        info["list_scope"] = "all" if rbac.can_view_all_files(role) else "own"
        return info

    # ------------------------------------------------------------- files
    def _usernames(self) -> dict[str, str]:
        return {u["user_id"]: u["username"] for u in self.db.list_users()}

    def list_files(self, token: str) -> list[dict[str, Any]]:
        """Authorized file list plus owner names and the last real verification result."""
        files = self.files.list_files(token)  # authorized by FileService/auth
        names = self._usernames()
        status = self.db.latest_file_verification([str(f["file_id"]) for f in files])
        for f in files:
            f["owner"] = names.get(str(f.get("owner_id")), "(unknown)")
            last = status.get(str(f["file_id"]))
            if last is None:
                f["integrity"] = "Not yet verified"
            elif last["outcome"] == "success":
                f["integrity"] = "Verified"
            else:
                f["integrity"] = "FAILED"
            f["integrity_ts"] = last["ts"] if last else None
        return files

    def upload_file(self, token: str, source_path: str) -> dict[str, Any]:
        return self.files.upload_file(token, source_path)

    def download_file(self, token: str, file_id: str, destination_path: str) -> str:
        return self.files.download_file(token, file_id, destination_path)

    def delete_file(self, token: str, file_id: str) -> None:
        self.files.delete_file(token, file_id)

    # ------------------------------------------------------------- audit
    def view_audit_log(
        self, token: str, *, limit: int = 500, action: str | None = None, outcome: str | None = None
    ) -> list[dict[str, Any]]:
        """Audit rows for Admin/Auditor with actor ids resolved to usernames."""
        rows = self.audit.view_audit_log(token, limit=limit, action=action, outcome=outcome)
        names = self._usernames()
        for r in rows:
            r["user"] = names.get(str(r.get("actor_id")), r.get("actor_id") or "-")
        return rows

    def verify_audit_log(self, token: str) -> ChainStatus:
        return self.audit.verify_chain(token)

    def recent_activity(self, token: str, limit: int = 8) -> list[dict[str, Any]]:
        """Dashboard feed. Admin/Auditor: all events (view_audit). Others: only
        their own events (least privilege: no view of other users' actions)."""
        info = self.auth.validate_session(token)
        if rbac.scope_for(info["role"], rbac.Action.VIEW_AUDIT) is not None:
            self.auth.require_permission(token, rbac.Action.VIEW_AUDIT.value)
            rows = self.db.query_audit(limit=limit)
        else:
            rows = self.db.query_audit(limit=limit, actor_id=info["user_id"])
        names = self._usernames()
        return [
            {
                "ts": r["ts"],
                "user": names.get(str(r["actor_id"]), r["actor_id"] or "-"),
                "action": r["action"],
                "outcome": r["outcome"],
                "file_id": r["file_id"],
            }
            for r in rows
        ]

    # ------------------------------------------------------- administration
    def list_users(self, token: str) -> list[dict[str, Any]]:
        """Account list for administrators (no hashes or salts)."""
        self.auth.require_permission(token, rbac.Action.MANAGE_USERS.value)
        now = self.auth.clock()
        users = self.db.list_users()
        for u in users:
            locked = u.get("locked_until")
            u["status"] = "Locked" if locked and float(locked) > now else "Active"
        return users

    def create_user(self, token: str, username: str, password: str, role: str) -> dict[str, Any]:
        return self.auth.create_user(token, username, password, role)

    def set_role(self, token: str, username: str, role: str) -> None:
        self.auth.set_role(token, username, role)

    def unlock_user(self, token: str, username: str) -> None:
        self.auth.unlock_user(token, username)

    # ------------------------------------------------------------ misc
    @staticmethod
    def error_message(exc: BaseException) -> str:
        """GUI-safe text for an exception (never internal details)."""
        if isinstance(exc, AuditUnavailable):
            return (
                "the operation was not completed because it could not be recorded "
                "in the audit log"
            )
        return safe_error_message(exc)

    @staticmethod
    def policy() -> dict[str, Any]:
        return {
            "max_file_mib": validation.MAX_FILE_SIZE // (1024 * 1024),
            "allowed_types": sorted(validation.ALLOWED_FILE_TYPES),
            "password_min": validation.PASSWORD_MIN_LEN,
            "username_rule": "3-32 characters, starts with a letter; letters, digits, . _ -",
        }

    def close(self) -> None:
        self.db.close()


def build_app(
    data_dir: str | Path | None = None,
    *,
    password_params: KdfParams = KdfParams(),
    kek_params: KdfParams = KdfParams(),
    **auth_overrides: Any,
) -> FileSecureApp:
    """Create and wire every component for one data directory.

    KDF parameters and ``auth_overrides`` (e.g. a fake clock) exist so tests
    can run quickly; production uses the defaults.
    """
    paths = ensure_paths(data_dir)
    db = Database(paths.db_file)
    vault = Vault(paths.vault_dir)
    audit = AuditLog(db, paths.audit_key_file, paths.audit_head_file)
    auth = AuthService(
        users=db,
        audit=audit,
        file_owner=owner_lookup_from_store(db),
        password_params=password_params,
        kek_params=kek_params,
        **auth_overrides,
    )
    audit.attach_auth(auth)
    files = FileService(
        auth=auth, validator=validation.Validator(), storage=vault, store=db, audit=audit
    )
    return FileSecureApp(paths=paths, db=db, vault=vault, audit=audit, auth=auth, files=files)
