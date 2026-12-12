"""Authentication and session management for FileSecure.

Responsibilities
- Registration of Standard Users (no self-registration of privileged roles).
- Argon2id salted password hashing via argon2-cffi (vetted library).
- Login with account lockout after repeated failures.
- Session tokens: creation, idle and absolute expiry, invalidation on logout.
- ``require_permission``: validates the session and enforces the RBAC matrix
  (``rbac.py``) with ownership checks for every protected operation. This is
  the function ``file_service.FileService`` calls before any file operation.
- Credential-derived key-encryption key (KEK): derived with Argon2id from the
  password and a per-user salt at login, kept only in session memory, and
  handed to the file service in the trusted context (architecture.md,
  "KEK handling (default)").
- Audit events (through ``record_event``) for registration, logins,
  failed logins, lockouts, logout, session expiry and authorization denials.

Storage is injected (``UserStore``), so this module has no SQL;
``database.py`` provides the real implementation with parameterized queries.
"""
from __future__ import annotations

import hashlib
import secrets
import logging
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Protocol

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from argon2.low_level import Type, hash_secret_raw

import rbac
from file_service import AuthError, PermissionDenied, ValidationError
from validation import normalize_username, password_problems, validate_username

# --------------------------------------------------------------------------
# Policy (proposed defaults for team agreement, TEAM_TASKS section 6)
# --------------------------------------------------------------------------
MAX_FAILED_ATTEMPTS = 5
LOCKOUT_SECONDS = 15 * 60
SESSION_IDLE_TIMEOUT = 15 * 60
SESSION_ABSOLUTE_TIMEOUT = 8 * 60 * 60
TOKEN_BYTES = 32
KEK_SALT_BYTES = 16
KEK_LEN = 32

_log = logging.getLogger(__name__)

GENERIC_LOGIN_ERROR = "invalid username or password"


class AccountLocked(AuthError):
    """Login refused because the account is temporarily locked."""


class SessionExpired(AuthError):
    """The session timed out; the user must log in again."""


# --------------------------------------------------------------------------
# Injected interfaces
# --------------------------------------------------------------------------
class UserStore(Protocol):
    """User persistence. Records are dicts with the fields written by register().

    Fields: user_id, username, password_hash, kek_salt (bytes), role,
    failed_attempts (int), locked_until (float epoch or None), created_at.
    """

    def create_user(self, record: dict[str, Any]) -> None: ...

    def get_user(self, user_id: str) -> dict[str, Any] | None: ...

    def get_user_by_username(self, username: str) -> dict[str, Any] | None: ...

    def update_user(self, user_id: str, fields: dict[str, Any]) -> None: ...

    def count_users(self, role: str | None = None) -> int: ...


class AuditService(Protocol):
    def record_event(
        self,
        actor_id: str | None,
        action: str,
        outcome: str,
        file_id: str | None = None,
        details: str | None = None,
    ) -> None: ...


OwnerLookup = Callable[[str], "str | None"]


def owner_lookup_from_store(store: Any) -> OwnerLookup:
    """Adapt a FileRecordStore (get_file_record) into an owner lookup."""

    def lookup(file_id: str) -> str | None:
        record = store.get_file_record(file_id)
        if not record:
            return None
        owner = record.get("owner_id")
        return str(owner) if owner is not None else None

    return lookup


@dataclass(frozen=True)
class KdfParams:
    """Argon2id cost parameters (RFC 9106 'second recommended' option by default)."""

    time_cost: int = 3
    memory_cost: int = 64 * 1024  # KiB
    parallelism: int = 4


@dataclass(frozen=True)
class AuthContext:
    """Trusted context returned by require_permission (consumed by FileService)."""

    user_id: str
    username: str
    role: str
    kek: bytes = field(repr=False)


@dataclass
class _Session:
    user_id: str
    username: str
    kek: bytearray = field(repr=False)
    created_at: float
    last_seen: float


def _token_key(token: str) -> str:
    # Sessions are indexed by a hash of the token so the raw bearer token is
    # not kept as a dictionary key.
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _wipe(buf: bytearray) -> None:
    # Best effort only: Python may hold other copies (see limitations doc).
    for i in range(len(buf)):
        buf[i] = 0


class AuthService:
    def __init__(
        self,
        *,
        users: UserStore,
        audit: AuditService,
        file_owner: OwnerLookup | None = None,
        password_params: KdfParams = KdfParams(),
        kek_params: KdfParams = KdfParams(),
        max_failed_attempts: int = MAX_FAILED_ATTEMPTS,
        lockout_seconds: float = LOCKOUT_SECONDS,
        idle_timeout: float = SESSION_IDLE_TIMEOUT,
        absolute_timeout: float = SESSION_ABSOLUTE_TIMEOUT,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.users = users
        self.audit = audit
        self.file_owner = file_owner
        self.kek_params = kek_params
        self.max_failed_attempts = max_failed_attempts
        self.lockout_seconds = lockout_seconds
        self.idle_timeout = idle_timeout
        self.absolute_timeout = absolute_timeout
        self.clock = clock
        self._hasher = PasswordHasher(
            time_cost=password_params.time_cost,
            memory_cost=password_params.memory_cost,
            parallelism=password_params.parallelism,
        )
        # Verified against when the username does not exist, so a failed login
        # takes about the same time whether or not the account exists.
        self._dummy_hash = self._hasher.hash(secrets.token_urlsafe(16))
        self._sessions: dict[str, _Session] = {}
        # Failure tracking for usernames that do not exist, so lockout
        # behaves identically for unknown accounts (no enumeration oracle).
        self._unknown_failures: dict[str, tuple[int, float | None]] = {}
        self._lock = threading.RLock()

    # ------------------------------------------------------------------ audit
    def _audit(
        self,
        actor_id: str | None,
        action: str,
        outcome: str,
        file_id: str | None = None,
        details: str | None = None,
    ) -> None:
        try:
            self.audit.record_event(actor_id, action, outcome, file_id=file_id, details=details)
        except Exception:
            # Never let an audit failure leak details to the caller, but make
            # it visible to operators.
            _log.warning("audit write failed for action=%s outcome=%s", action, outcome)

    # ---------------------------------------------------------- registration
    def _create_account(self, username: str, password: str, role: rbac.Role, *, allow_reserved: bool) -> dict[str, Any]:
        canonical = validate_username(username, allow_reserved=allow_reserved)
        problems = password_problems(password, canonical)
        if problems:
            raise ValidationError("; ".join(problems))
        with self._lock:
            if self.users.get_user_by_username(canonical) is not None:
                raise ValidationError("username is not available")
            record = {
                "user_id": f"user_{secrets.token_hex(16)}",
                "username": canonical,
                "password_hash": self._hasher.hash(password),
                "kek_salt": secrets.token_bytes(KEK_SALT_BYTES),
                "role": role.value,
                "failed_attempts": 0,
                "locked_until": None,
                "created_at": self.clock(),
            }
            self.users.create_user(record)
        return {"user_id": record["user_id"], "username": canonical, "role": role.value}

    def register(self, username: str, password: str) -> dict[str, Any]:
        """Self-register a Standard User. There is no role parameter on purpose."""
        try:
            user = self._create_account(username, password, rbac.SELF_REGISTRATION_ROLE, allow_reserved=False)
        except ValidationError as exc:
            self._audit(None, "register", "failure", details="ValidationError")
            raise
        self._audit(user["user_id"], "register", "success")
        return user

    def bootstrap_admin(self, username: str, password: str) -> dict[str, Any]:
        """Create the first Admin. Refused once any Admin exists.

        Intended for first-run setup from main.py, never from the
        registration screen.
        """
        with self._lock:
            if self.users.count_users(rbac.Role.ADMIN.value) > 0:
                self._audit(None, "bootstrap_admin", "denied")
                raise PermissionDenied("an administrator already exists")
            user = self._create_account(username, password, rbac.Role.ADMIN, allow_reserved=True)
        self._audit(user["user_id"], "bootstrap_admin", "success")
        return user

    def create_user(self, session_token: str, username: str, password: str, role: str) -> dict[str, Any]:
        """Admin-only: create an account with any role."""
        ctx = self.require_permission(session_token, rbac.Action.MANAGE_USERS.value)
        parsed = rbac.parse_role(role)
        if parsed is None:
            raise ValidationError("unknown role")
        user = self._create_account(username, password, parsed, allow_reserved=False)
        self._audit(ctx.user_id, "create_user", "success", details=f"role={parsed.value}")
        return user

    def set_role(self, session_token: str, username: str, role: str) -> None:
        """Admin-only: change another user's role (admins cannot change their own)."""
        ctx = self.require_permission(session_token, rbac.Action.MANAGE_USERS.value)
        parsed = rbac.parse_role(role)
        if parsed is None:
            raise ValidationError("unknown role")
        target = self.users.get_user_by_username(normalize_username(username))
        if target is None:
            raise ValidationError("user not found")
        if str(target["user_id"]) == ctx.user_id:
            self._audit(ctx.user_id, "set_role", "denied", details="self")
            raise PermissionDenied("you cannot change your own role")
        self.users.update_user(str(target["user_id"]), {"role": parsed.value})
        self._audit(ctx.user_id, "set_role", "success", details=f"target={target['user_id']} role={parsed.value}")

    def unlock_user(self, session_token: str, username: str) -> None:
        """Admin-only: clear a lockout."""
        ctx = self.require_permission(session_token, rbac.Action.MANAGE_USERS.value)
        target = self.users.get_user_by_username(normalize_username(username))
        if target is None:
            raise ValidationError("user not found")
        self.users.update_user(str(target["user_id"]), {"failed_attempts": 0, "locked_until": None})
        self._audit(ctx.user_id, "unlock_user", "success", details=f"target={target['user_id']}")

    # ----------------------------------------------------------------- login
    def _derive_kek(self, password: str, salt: bytes) -> bytearray:
        p = self.kek_params
        raw = hash_secret_raw(
            secret=password.encode("utf-8"),
            salt=bytes(salt),
            time_cost=p.time_cost,
            memory_cost=p.memory_cost,
            parallelism=p.parallelism,
            hash_len=KEK_LEN,
            type=Type.ID,
        )
        return bytearray(raw)

    def _verify_password(self, stored_hash: str, password: str) -> bool:
        try:
            return self._hasher.verify(stored_hash, password)
        except (VerifyMismatchError, VerificationError, InvalidHashError):
            return False

    def _unknown_user_failure(self, key: str, now: float) -> bool:
        """Record a failure for a non-existent username; return True if now 'locked'."""
        count, locked_until = self._unknown_failures.get(key, (0, None))
        if locked_until is not None and locked_until > now:
            return True
        if locked_until is not None:
            count = 0
        count += 1
        locked = None
        if count >= self.max_failed_attempts:
            locked = now + self.lockout_seconds
        self._unknown_failures[key] = (count, locked)
        return False

    def login(self, username: str, password: str) -> str:
        """Authenticate and return a new session token.

        Errors are deliberately generic: the caller cannot tell a wrong
        password from an unknown or malformed username.
        """
        if not isinstance(username, str) or not isinstance(password, str):
            raise AuthError(GENERIC_LOGIN_ERROR)
        canonical = normalize_username(username)
        now = self.clock()
        with self._lock:
            user = None
            try:
                validate_username(canonical, allow_reserved=True)
                user = self.users.get_user_by_username(canonical)
            except ValidationError:
                user = None

            if user is None:
                # Spend the same hashing effort as a real verification.
                self._verify_password(self._dummy_hash, password)
                key = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
                count, locked_until = self._unknown_failures.get(key, (0, None))
                if locked_until is not None and locked_until > now:
                    self._audit(None, "login", "locked", details="unknown_user")
                    raise AccountLocked("account temporarily locked; try again later")
                self._unknown_user_failure(key, now)
                self._audit(None, "login", "failure", details="unknown_user")
                raise AuthError(GENERIC_LOGIN_ERROR)

            user_id = str(user["user_id"])
            locked_until = user.get("locked_until")
            if locked_until is not None and float(locked_until) > now:
                self._audit(user_id, "login", "locked")
                raise AccountLocked("account temporarily locked; try again later")

            if not self._verify_password(str(user["password_hash"]), password):
                failed = int(user.get("failed_attempts") or 0)
                if locked_until is not None:  # previous lock expired: start over
                    failed = 0
                failed += 1
                fields: dict[str, Any] = {"failed_attempts": failed, "locked_until": None}
                if failed >= self.max_failed_attempts:
                    fields["locked_until"] = now + self.lockout_seconds
                self.users.update_user(user_id, fields)
                self._audit(user_id, "login", "failure", details=f"attempt={failed}")
                if fields["locked_until"] is not None:
                    self._audit(user_id, "lockout", "success", details=f"seconds={int(self.lockout_seconds)}")
                raise AuthError(GENERIC_LOGIN_ERROR)

            updates: dict[str, Any] = {"failed_attempts": 0, "locked_until": None}
            if self._hasher.check_needs_rehash(str(user["password_hash"])):
                updates["password_hash"] = self._hasher.hash(password)
            self.users.update_user(user_id, updates)

            kek = self._derive_kek(password, user["kek_salt"])
            token = secrets.token_urlsafe(TOKEN_BYTES)
            self._sessions[_token_key(token)] = _Session(
                user_id=user_id,
                username=str(user["username"]),
                kek=kek,
                created_at=now,
                last_seen=now,
            )
        self._audit(user_id, "login", "success")
        return token

    # -------------------------------------------------------------- sessions
    def _end_session(self, key: str) -> _Session | None:
        session = self._sessions.pop(key, None)
        if session is not None:
            _wipe(session.kek)
        return session

    def _get_session(self, session_token: str) -> _Session:
        if not isinstance(session_token, str) or not session_token:
            raise AuthError("not logged in")
        key = _token_key(session_token)
        now = self.clock()
        with self._lock:
            session = self._sessions.get(key)
            if session is None:
                raise AuthError("not logged in")
            idle = now - session.last_seen > self.idle_timeout
            too_old = now - session.created_at > self.absolute_timeout
            if idle or too_old:
                self._end_session(key)
                self._audit(session.user_id, "session_expired", "success", details="idle" if idle else "absolute")
                raise SessionExpired("session expired; please log in again")
            session.last_seen = now
            return session

    def validate_session(self, session_token: str) -> dict[str, Any]:
        """Validate a token and return non-secret session info for the GUI."""
        session = self._get_session(session_token)
        user = self.users.get_user(session.user_id)
        if user is None:
            with self._lock:
                self._end_session(_token_key(session_token))
            raise AuthError("not logged in")
        return {"user_id": session.user_id, "username": session.username, "role": str(user["role"])}

    def logout(self, session_token: str) -> bool:
        """Invalidate the session. Returns False if it was not active."""
        if not isinstance(session_token, str) or not session_token:
            return False
        with self._lock:
            session = self._end_session(_token_key(session_token))
        if session is None:
            return False
        self._audit(session.user_id, "logout", "success")
        return True

    def active_session_count(self) -> int:
        with self._lock:
            return len(self._sessions)

    # --------------------------------------------------------- authorization
    def require_permission(self, session_token: str, action: str, file_id: str | None = None) -> AuthContext:
        """Validate the session and enforce RBAC + ownership (deny by default).

        The role is re-read from the user store on every call, so role
        changes take effect immediately; nothing the GUI sends about identity
        or role is trusted.
        """
        session = self._get_session(session_token)
        user = self.users.get_user(session.user_id)
        if user is None:
            with self._lock:
                self._end_session(_token_key(session_token))
            raise AuthError("not logged in")
        role = str(user["role"])

        parsed_action = rbac.parse_action(action)
        owner_id: str | None = None
        if parsed_action in rbac.FILE_ACTIONS:
            if not isinstance(file_id, str) or not file_id or self.file_owner is None:
                owner_id = None
            else:
                try:
                    owner_id = self.file_owner(file_id)
                except Exception:
                    owner_id = None

        if not rbac.is_allowed(role, action, user_id=session.user_id, owner_id=owner_id):
            # Same message whether the file is missing or owned by someone else.
            self._audit(session.user_id, parsed_action.value if parsed_action else "unknown_action", "denied", file_id=file_id, details=f"role={role}")
            raise PermissionDenied("you do not have permission to perform this action")

        return AuthContext(
            user_id=session.user_id,
            username=session.username,
            role=role,
            kek=bytes(session.kek),
        )


def safe_error_message(exc: BaseException) -> str:
    """Map any exception to a message that is safe to show in the GUI."""
    from file_service import IntegrityFailure, NotFoundError, ServiceError

    if isinstance(exc, (AuthError, PermissionDenied, ValidationError, NotFoundError)):
        return str(exc)
    if isinstance(exc, IntegrityFailure):
        return "the file failed its integrity check and was not released"
    if isinstance(exc, ServiceError):
        return "the operation could not be completed"
    return "an unexpected error occurred"

