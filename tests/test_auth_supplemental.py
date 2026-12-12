"""Supplemental unit tests for auth.AuthService (written in the final phase).

Bilgehan's original tests/test_auth.py is missing from the combined project;
these tests were written independently against the actual interface of
auth.py and the behaviour documented in docs/auth_access_control.md. They use
in-memory fakes (tests/supplemental_fakes.py) instead of SQLite.
"""

from __future__ import annotations

import inspect

import pytest

import auth
from auth import AccountLocked, SessionExpired, safe_error_message
from file_service import (
    AuthError,
    IntegrityFailure,
    PermissionDenied,
    ServiceError,
    ValidationError,
)
from tests.supplemental_fakes import OTHER_PASSWORD, STRONG_PASSWORD, make_auth


@pytest.fixture
def env():
    service, users, audit, clock, owners = make_auth()
    return {"auth": service, "users": users, "audit": audit, "clock": clock, "owners": owners}


def _admin_token(env) -> str:
    env["auth"].bootstrap_admin("admin", STRONG_PASSWORD)
    return env["auth"].login("admin", STRONG_PASSWORD)


# ------------------------------------------------------------------ registration
def test_valid_registration_creates_standard_user_with_argon2id_hash(env):
    user = env["auth"].register("alice", STRONG_PASSWORD)
    stored = env["users"].get_user(user["user_id"])
    assert user["role"] == "user" and stored["role"] == "user"
    assert stored["password_hash"].startswith("$argon2id$")
    assert STRONG_PASSWORD not in stored["password_hash"]
    assert isinstance(stored["kek_salt"], bytes) and len(stored["kek_salt"]) == auth.KEK_SALT_BYTES
    assert env["audit"].has("register", "success")


@pytest.mark.parametrize("username", ["ab", "1alice", "a" * 33, "bad name", "al!ce", "", "ålice"])
def test_invalid_usernames_rejected_at_registration(env, username):
    with pytest.raises(ValidationError):
        env["auth"].register(username, STRONG_PASSWORD)
    assert env["users"].count_users() == 0
    assert env["audit"].has("register", "failure")


def test_duplicate_username_rejected_case_insensitively(env):
    env["auth"].register("alice", STRONG_PASSWORD)
    for duplicate in ("alice", "ALICE", "  Alice "):
        with pytest.raises(ValidationError, match="not available"):
            env["auth"].register(duplicate, OTHER_PASSWORD)
    assert env["users"].count_users() == 1


@pytest.mark.parametrize("reserved", ["admin", "administrator", "root", "auditor", "system"])
def test_reserved_usernames_cannot_self_register(env, reserved):
    with pytest.raises(ValidationError):
        env["auth"].register(reserved, STRONG_PASSWORD)


@pytest.mark.parametrize(
    "weak",
    [
        "Short-1a",  # too short
        "alllowercaseletters",  # one character class
        "password1234",  # common password
        "Alice-Password-9",  # contains the username
        "Has\tControl-Char9",  # control character
        "A" * 120 + "b1!" + "c" * 10,  # longer than 128
    ],
)
def test_weak_passwords_rejected(env, weak):
    with pytest.raises(ValidationError):
        env["auth"].register("alice", weak)


def test_same_password_gives_unique_salts_and_hashes(env):
    a = env["auth"].register("alice", STRONG_PASSWORD)
    b = env["auth"].register("bob", STRONG_PASSWORD)
    ua, ub = env["users"].get_user(a["user_id"]), env["users"].get_user(b["user_id"])
    assert ua["password_hash"] != ub["password_hash"]
    assert ua["kek_salt"] != ub["kek_salt"]


def test_register_has_no_role_parameter():
    assert list(inspect.signature(auth.AuthService.register).parameters) == [
        "self",
        "username",
        "password",
    ]


# ------------------------------------------------------------------------ login
def test_successful_login_creates_session(env):
    env["auth"].register("alice", STRONG_PASSWORD)
    token = env["auth"].login("Alice", STRONG_PASSWORD)  # usernames are case-insensitive
    info = env["auth"].validate_session(token)
    assert info["username"] == "alice" and info["role"] == "user"
    assert len(token) >= 40 and env["auth"].active_session_count() == 1
    assert env["audit"].has("login", "success")


def test_wrong_password_unknown_and_malformed_user_give_identical_errors(env):
    env["auth"].register("alice", STRONG_PASSWORD)
    messages = set()
    for username, password in [
        ("alice", "Wrong-Password-1"),
        ("nobody", STRONG_PASSWORD),
        ("x'; DROP TABLE users;--", STRONG_PASSWORD),
    ]:
        with pytest.raises(AuthError) as exc:
            env["auth"].login(username, password)
        assert not isinstance(exc.value, AccountLocked)
        messages.add(str(exc.value))
    assert messages == {auth.GENERIC_LOGIN_ERROR}


def test_non_string_credentials_rejected(env):
    with pytest.raises(AuthError):
        env["auth"].login(None, STRONG_PASSWORD)  # type: ignore[arg-type]


def test_failed_attempts_counted_and_reset_on_success(env):
    user = env["auth"].register("alice", STRONG_PASSWORD)
    for expected in (1, 2, 3):
        with pytest.raises(AuthError):
            env["auth"].login("alice", "Wrong-Password-1")
        assert env["users"].get_user(user["user_id"])["failed_attempts"] == expected
    env["auth"].login("alice", STRONG_PASSWORD)
    assert env["users"].get_user(user["user_id"])["failed_attempts"] == 0


def test_lockout_blocks_correct_password_then_expires(env):
    env["auth"].register("alice", STRONG_PASSWORD)
    for _ in range(auth.MAX_FAILED_ATTEMPTS):
        with pytest.raises(AuthError):
            env["auth"].login("alice", "Wrong-Password-1")
    with pytest.raises(AccountLocked):
        env["auth"].login("alice", STRONG_PASSWORD)
    assert env["audit"].has("lockout", "success") and env["audit"].has("login", "locked")
    env["clock"].advance(auth.LOCKOUT_SECONDS + 1)
    assert env["auth"].login("alice", STRONG_PASSWORD)


def test_unknown_usernames_lock_out_too(env):
    for _ in range(auth.MAX_FAILED_ATTEMPTS):
        with pytest.raises(AuthError):
            env["auth"].login("ghost", STRONG_PASSWORD)
    with pytest.raises(AccountLocked):
        env["auth"].login("ghost", STRONG_PASSWORD)


def test_admin_can_unlock_locked_account(env):
    admin = _admin_token(env)
    env["auth"].register("alice", STRONG_PASSWORD)
    for _ in range(auth.MAX_FAILED_ATTEMPTS):
        with pytest.raises(AuthError):
            env["auth"].login("alice", "Wrong-Password-1")
    env["auth"].unlock_user(admin, "alice")
    assert env["auth"].login("alice", STRONG_PASSWORD)
    assert env["audit"].has("unlock_user", "success")


def test_kek_is_deterministic_per_user_and_never_stored(env):
    a = env["auth"].register("alice", STRONG_PASSWORD)
    env["auth"].register("bob", STRONG_PASSWORD)
    k1 = env["auth"].require_permission(env["auth"].login("alice", STRONG_PASSWORD), "upload").kek
    k2 = env["auth"].require_permission(env["auth"].login("alice", STRONG_PASSWORD), "upload").kek
    kb = env["auth"].require_permission(env["auth"].login("bob", STRONG_PASSWORD), "upload").kek
    assert len(k1) == 32 and k1 == k2 and k1 != kb
    stored = env["users"].get_user(a["user_id"])
    assert all(k1 not in v for v in stored.values() if isinstance(v, bytes))
    assert "kek" not in repr(
        env["auth"].require_permission(env["auth"].login("alice", STRONG_PASSWORD), "upload")
    )


# --------------------------------------------------------------------- sessions
def test_idle_timeout_and_activity_refresh(env):
    env["auth"].register("alice", STRONG_PASSWORD)
    token = env["auth"].login("alice", STRONG_PASSWORD)
    env["clock"].advance(auth.SESSION_IDLE_TIMEOUT - 60)
    env["auth"].validate_session(token)  # activity refreshes the idle timer
    env["clock"].advance(auth.SESSION_IDLE_TIMEOUT - 60)
    env["auth"].validate_session(token)
    env["clock"].advance(auth.SESSION_IDLE_TIMEOUT + 1)
    with pytest.raises(SessionExpired):
        env["auth"].validate_session(token)
    with pytest.raises(AuthError):
        env["auth"].validate_session(token)  # expired sessions are removed
    assert env["audit"].has("session_expired", "success")


def test_absolute_timeout_applies_even_to_active_sessions(env):
    env["auth"].register("alice", STRONG_PASSWORD)
    token = env["auth"].login("alice", STRONG_PASSWORD)
    step = auth.SESSION_IDLE_TIMEOUT - 60
    for _ in range(int(auth.SESSION_ABSOLUTE_TIMEOUT // step) + 2):
        env["clock"].advance(step)
        try:
            env["auth"].validate_session(token)
        except SessionExpired:
            break
    else:
        pytest.fail("session survived past the absolute timeout")


def test_logout_invalidates_token(env):
    env["auth"].register("alice", STRONG_PASSWORD)
    token = env["auth"].login("alice", STRONG_PASSWORD)
    assert env["auth"].logout(token) is True
    assert env["auth"].logout(token) is False
    with pytest.raises(AuthError):
        env["auth"].require_permission(token, "upload")
    assert env["auth"].active_session_count() == 0


@pytest.mark.parametrize("token", ["", "forged", None, 12345])
def test_invalid_tokens_rejected(env, token):
    with pytest.raises(AuthError):
        env["auth"].validate_session(token)  # type: ignore[arg-type]
    assert env["auth"].logout(token) is False  # type: ignore[arg-type]


def test_role_change_applies_to_existing_session(env):
    admin = _admin_token(env)
    env["auth"].register("alice", STRONG_PASSWORD)
    token = env["auth"].login("alice", STRONG_PASSWORD)
    assert env["auth"].require_permission(token, "upload")
    env["auth"].set_role(admin, "alice", "auditor")
    with pytest.raises(PermissionDenied):
        env["auth"].require_permission(token, "upload")
    assert env["auth"].require_permission(token, "view_audit")


# ------------------------------------------------------ privileged accounts
def test_bootstrap_admin_only_once(env):
    env["auth"].bootstrap_admin("admin", STRONG_PASSWORD)
    with pytest.raises(PermissionDenied):
        env["auth"].bootstrap_admin("second", STRONG_PASSWORD)
    assert env["users"].count_users("admin") == 1
    assert env["audit"].has("bootstrap_admin", "denied")


def test_only_admin_can_create_privileged_accounts(env):
    admin = _admin_token(env)
    env["auth"].register("alice", STRONG_PASSWORD)
    alice = env["auth"].login("alice", STRONG_PASSWORD)
    with pytest.raises(PermissionDenied):
        env["auth"].create_user(alice, "mallory", STRONG_PASSWORD, "admin")
    with pytest.raises(ValidationError):
        env["auth"].create_user(admin, "carol", STRONG_PASSWORD, "superuser")
    created = env["auth"].create_user(admin, "carol", STRONG_PASSWORD, "auditor")
    assert created["role"] == "auditor"


def test_admin_cannot_change_own_role_and_users_cannot_change_roles(env):
    admin = _admin_token(env)
    env["auth"].register("alice", STRONG_PASSWORD)
    alice = env["auth"].login("alice", STRONG_PASSWORD)
    with pytest.raises(PermissionDenied):
        env["auth"].set_role(admin, "admin", "user")
    with pytest.raises(PermissionDenied):
        env["auth"].set_role(alice, "alice", "admin")
    with pytest.raises(ValidationError):
        env["auth"].set_role(admin, "nobody", "user")


def test_audit_details_never_contain_passwords_or_tokens(env):
    env["auth"].register("alice", STRONG_PASSWORD)
    token = env["auth"].login("alice", STRONG_PASSWORD)
    with pytest.raises(AuthError):
        env["auth"].login("alice", "Wrong-Password-1")
    text = repr(env["audit"].events)
    assert STRONG_PASSWORD not in text and "Wrong-Password-1" not in text and token not in text


def test_safe_error_message_hides_internals():
    assert (
        safe_error_message(ValidationError("file type is not allowed"))
        == "file type is not allowed"
    )
    assert "integrity" in safe_error_message(IntegrityFailure("tag mismatch at offset 4"))
    assert (
        safe_error_message(ServiceError("sqlite: no such table"))
        == "the operation could not be completed"
    )
    assert safe_error_message(RuntimeError("C:\\secret\\path")) == "an unexpected error occurred"
