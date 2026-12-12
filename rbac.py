"""Role-based access control for FileSecure (Authentication & Access Control).

Defines the role-permission matrix and a pure, deny-by-default decision
function. ``auth.AuthService.require_permission`` calls ``is_allowed`` for
every protected operation, using the role read from the user store (never a
role supplied by the GUI) and the file owner read from the metadata store.

Proposed matrix (for team agreement, TEAM_TASKS section 6):

| Action        | Admin       | Standard User | Read-Only/Auditor |
|---------------|-------------|---------------|-------------------|
| upload        | yes (own)   | yes (own)     | no                |
| list          | all files   | own files     | all files (metadata only) |
| download      | own files   | own files     | no                |
| delete        | any file    | own files     | no                |
| view_audit    | yes         | no            | yes               |
| manage_users  | yes         | no            | no                |

Admin download is limited to the admin's own files because, in the current
key design (architecture.md), file keys are wrapped with the owner's
credential-derived KEK, so nobody else can decrypt them anyway.
"""
from __future__ import annotations

from enum import Enum


class Role(str, Enum):
    ADMIN = "admin"
    USER = "user"
    AUDITOR = "auditor"


class Action(str, Enum):
    UPLOAD = "upload"
    LIST = "list"
    DOWNLOAD = "download"
    DELETE = "delete"
    VIEW_AUDIT = "view_audit"
    MANAGE_USERS = "manage_users"
    SHARE = "share"  # optional feature; granted to no role until the team adopts it


class Scope(str, Enum):
    OWN = "own"  # only resources the caller owns
    ANY = "any"  # any resource


# Actions that target a single file and therefore need a file_id + owner.
FILE_ACTIONS = frozenset({Action.DOWNLOAD, Action.DELETE, Action.SHARE})

PERMISSIONS: dict[Role, dict[Action, Scope]] = {
    Role.ADMIN: {
        Action.UPLOAD: Scope.OWN,
        Action.LIST: Scope.ANY,
        Action.DOWNLOAD: Scope.OWN,
        Action.DELETE: Scope.ANY,
        Action.VIEW_AUDIT: Scope.ANY,
        Action.MANAGE_USERS: Scope.ANY,
    },
    Role.USER: {
        Action.UPLOAD: Scope.OWN,
        Action.LIST: Scope.OWN,
        Action.DOWNLOAD: Scope.OWN,
        Action.DELETE: Scope.OWN,
    },
    Role.AUDITOR: {
        Action.LIST: Scope.ANY,
        Action.VIEW_AUDIT: Scope.ANY,
    },
}

# Roles a user may obtain through self-registration.
SELF_REGISTRATION_ROLE = Role.USER


def parse_role(role: object) -> Role | None:
    """Return the Role for a stored value, or None if it is not a known role."""
    if isinstance(role, Role):
        return role
    if not isinstance(role, str):
        return None
    try:
        return Role(role)
    except ValueError:
        return None


def parse_action(action: object) -> Action | None:
    if isinstance(action, Action):
        return action
    if not isinstance(action, str):
        return None
    try:
        return Action(action)
    except ValueError:
        return None


def scope_for(role: object, action: object) -> Scope | None:
    """Return the granted scope, or None if the role may not perform the action."""
    r, a = parse_role(role), parse_action(action)
    if r is None or a is None:
        return None
    return PERMISSIONS.get(r, {}).get(a)


def is_allowed(
    role: object,
    action: object,
    *,
    user_id: str,
    owner_id: str | None = None,
) -> bool:
    """Deny-by-default permission decision.

    - Unknown role or action: deny.
    - Action not in the role's matrix row: deny.
    - File-scoped action (download/delete/share) with OWN scope: allow only
      if the file owner is known and equals ``user_id``.
    - File-scoped action without a known owner: deny.
    """
    scope = scope_for(role, action)
    if scope is None or not user_id:
        return False
    if parse_action(action) in FILE_ACTIONS:
        if owner_id is None:
            return False
        if scope is Scope.OWN:
            return str(owner_id) == str(user_id)
    return True


def can_view_all_files(role: object) -> bool:
    """True if the role's 'list' permission covers every user's file metadata."""
    return scope_for(role, Action.LIST) is Scope.ANY


def permission_matrix() -> list[dict[str, str]]:
    """Return the matrix as rows for documentation or an admin GUI view."""
    rows = []
    for action in Action:
        row = {"action": action.value}
        for role in Role:
            scope = PERMISSIONS[role].get(action)
            row[role.value] = scope.value if scope else "deny"
        rows.append(row)
    return rows
