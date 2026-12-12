"""Supplemental unit tests for rbac.py and AuthService.require_permission.

Written in the final phase because Bilgehan's original tests/test_rbac.py is
missing. Expected outcomes follow the matrix documented in rbac.py and
docs/auth_access_control.md section 5; the policy itself was not changed.
"""

from __future__ import annotations

import pytest

import rbac
from file_service import AuthError, PermissionDenied
from tests.supplemental_fakes import STRONG_PASSWORD, make_auth

ME, OTHER = "user_me", "user_other"

# (role, action) -> expected for: own file, other user's file, no file context.
MATRIX = {
    ("admin", "upload"): (None, None, True),
    ("admin", "list"): (None, None, True),
    ("admin", "download"): (True, False, None),
    ("admin", "delete"): (True, True, None),
    ("admin", "view_audit"): (None, None, True),
    ("admin", "manage_users"): (None, None, True),
    ("admin", "share"): (False, False, None),
    ("user", "upload"): (None, None, True),
    ("user", "list"): (None, None, True),
    ("user", "download"): (True, False, None),
    ("user", "delete"): (True, False, None),
    ("user", "view_audit"): (None, None, False),
    ("user", "manage_users"): (None, None, False),
    ("user", "share"): (False, False, None),
    ("auditor", "upload"): (None, None, False),
    ("auditor", "list"): (None, None, True),
    ("auditor", "download"): (False, False, None),
    ("auditor", "delete"): (False, False, None),
    ("auditor", "view_audit"): (None, None, True),
    ("auditor", "manage_users"): (None, None, False),
    ("auditor", "share"): (False, False, None),
}


@pytest.mark.parametrize("role,action", sorted(MATRIX))
def test_documented_permission_matrix(role, action):
    own, other, no_file = MATRIX[(role, action)]
    if own is not None:
        assert rbac.is_allowed(role, action, user_id=ME, owner_id=ME) is own
    if other is not None:
        assert rbac.is_allowed(role, action, user_id=ME, owner_id=OTHER) is other
    if no_file is not None:
        assert rbac.is_allowed(role, action, user_id=ME) is no_file


def test_matrix_table_covers_every_role_and_action():
    rows = {r["action"]: r for r in rbac.permission_matrix()}
    assert set(rows) == {a.value for a in rbac.Action}
    assert rows["download"] == {
        "action": "download",
        "admin": "own",
        "user": "own",
        "auditor": "deny",
    }
    assert rows["share"]["admin"] == rows["share"]["user"] == rows["share"]["auditor"] == "deny"


@pytest.mark.parametrize(
    "role,action,user_id,owner",
    [
        ("superuser", "upload", ME, None),  # unknown role
        ("admin", "format_disk", ME, None),  # unknown action
        (None, "list", ME, None),
        ("admin", None, ME, None),
        ("admin", "list", "", None),  # missing user id
        ("admin", "delete", ME, None),  # file action without a known owner
        ("user", "download", ME, None),
    ],
)
def test_default_deny(role, action, user_id, owner):
    assert rbac.is_allowed(role, action, user_id=user_id, owner_id=owner) is False


def test_parsers_and_scope_helpers():
    assert rbac.parse_role("auditor") is rbac.Role.AUDITOR
    assert rbac.parse_role("Admin") is None and rbac.parse_role(5) is None
    assert rbac.parse_action("view_audit") is rbac.Action.VIEW_AUDIT
    assert rbac.can_view_all_files("admin") and rbac.can_view_all_files("auditor")
    assert not rbac.can_view_all_files("user") and not rbac.can_view_all_files("bogus")
    assert rbac.SELF_REGISTRATION_ROLE is rbac.Role.USER


# ------------------------------------ require_permission (service-level checks)
@pytest.fixture
def svc():
    service, users, audit, clock, owners = make_auth()
    service.bootstrap_admin("admin", STRONG_PASSWORD)
    admin = service.login("admin", STRONG_PASSWORD)
    service.register("alice", STRONG_PASSWORD)
    service.register("bob", STRONG_PASSWORD)
    service.create_user(admin, "carol", STRONG_PASSWORD, "auditor")
    tokens = {n: service.login(n, STRONG_PASSWORD) for n in ("alice", "bob", "carol")}
    tokens["admin"] = admin
    ids = {n: users.get_user_by_username(n)["user_id"] for n in ("admin", "alice", "bob", "carol")}
    owners["file_alice"] = ids["alice"]
    return service, tokens, audit


def test_owner_may_download_and_delete_own_file(svc):
    service, tokens, _ = svc
    assert service.require_permission(tokens["alice"], "download", file_id="file_alice")
    assert service.require_permission(tokens["alice"], "delete", file_id="file_alice")


@pytest.mark.parametrize(
    "who,action",
    [
        ("bob", "download"),
        ("bob", "delete"),
        ("admin", "download"),
        ("carol", "download"),
        ("carol", "delete"),
    ],
)
def test_other_users_file_denied(svc, who, action):
    service, tokens, audit = svc
    with pytest.raises(PermissionDenied):
        service.require_permission(tokens[who], action, file_id="file_alice")
    assert audit.has(action, "denied")


def test_admin_may_delete_any_file(svc):
    service, tokens, _ = svc
    assert service.require_permission(tokens["admin"], "delete", file_id="file_alice")


def test_missing_file_and_foreign_file_give_same_denial(svc):
    service, tokens, _ = svc
    messages = set()
    for file_id in ("file_alice", "file_does_not_exist", "", None):
        with pytest.raises(PermissionDenied) as exc:
            service.require_permission(tokens["bob"], "download", file_id=file_id)
        messages.add(str(exc.value))
    assert len(messages) == 1


@pytest.mark.parametrize(
    "who,action,allowed",
    [
        ("alice", "upload", True),
        ("carol", "upload", False),
        ("alice", "view_audit", False),
        ("carol", "view_audit", True),
        ("admin", "view_audit", True),
        ("alice", "manage_users", False),
        ("carol", "manage_users", False),
        ("admin", "manage_users", True),
        ("alice", "unknown_action", False),
    ],
)
def test_role_permissions_through_service(svc, who, action, allowed):
    service, tokens, _ = svc
    if allowed:
        ctx = service.require_permission(tokens[who], action)
        assert ctx.username == who or (who == "admin" and ctx.role == "admin")
    else:
        with pytest.raises(PermissionDenied):
            service.require_permission(tokens[who], action)


def test_identity_comes_from_session_not_caller(svc):
    service, tokens, _ = svc
    ctx = service.require_permission(tokens["alice"], "upload")
    assert ctx.username == "alice" and ctx.role == "user"
    with pytest.raises(AuthError):
        service.require_permission("alice", "upload")  # a username is not a token
