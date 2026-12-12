"""Test doubles for the supplemental auth/RBAC/validation unit tests.

These are NOT Bilgehan's original ``tests/auth_fakes.py`` (that file is missing
from the combined project). They were written independently in the final
phase so that ``auth.AuthService`` can be tested without SQLite or the GUI.
"""

from __future__ import annotations

import copy
from typing import Any

from auth import AuthService, KdfParams

# Argon2 cost lowered only to keep the suite fast; the code paths are unchanged.
FAST_KDF = KdfParams(time_cost=1, memory_cost=8 * 1024, parallelism=1)
STRONG_PASSWORD = "Correct-Horse-42"
OTHER_PASSWORD = "Another-Strong-77"


class FakeClock:
    """Controllable clock so lockout and session timeouts can be tested instantly."""

    def __init__(self, start: float = 1_700_000_000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class InMemoryUserStore:
    """Implements the auth.UserStore protocol with a dictionary."""

    def __init__(self) -> None:
        self.users: dict[str, dict[str, Any]] = {}

    def create_user(self, record: dict[str, Any]) -> None:
        self.users[record["user_id"]] = copy.deepcopy(record)

    def get_user(self, user_id: str) -> dict[str, Any] | None:
        user = self.users.get(user_id)
        return copy.deepcopy(user) if user else None

    def get_user_by_username(self, username: str) -> dict[str, Any] | None:
        for user in self.users.values():
            if user["username"] == username:
                return copy.deepcopy(user)
        return None

    def update_user(self, user_id: str, fields: dict[str, Any]) -> None:
        self.users[user_id].update(fields)

    def count_users(self, role: str | None = None) -> int:
        return sum(1 for u in self.users.values() if role is None or u["role"] == role)


class RecordingAudit:
    """Implements the record_event interface and keeps every event for assertions."""

    def __init__(self) -> None:
        self.events: list[dict[str, Any]] = []

    def record_event(self, actor_id, action, outcome, file_id=None, details=None) -> None:
        self.events.append(
            {
                "actor_id": actor_id,
                "action": action,
                "outcome": outcome,
                "file_id": file_id,
                "details": details,
            }
        )

    def has(self, action: str, outcome: str) -> bool:
        return any(e["action"] == action and e["outcome"] == outcome for e in self.events)


def make_auth(owners: dict[str, str] | None = None, **overrides: Any):
    """Build a real AuthService on fakes. ``owners`` maps file_id -> owner user_id."""
    clock = FakeClock()
    users = InMemoryUserStore()
    audit = RecordingAudit()
    owner_map = owners if owners is not None else {}
    service = AuthService(
        users=users,
        audit=audit,
        file_owner=owner_map.get,
        password_params=FAST_KDF,
        kek_params=FAST_KDF,
        clock=clock,
        **overrides,
    )
    return service, users, audit, clock, owner_map
