"""Tamper-evident audit log for FileSecure (accountability).

Implements the ``record_event`` interface that ``auth.AuthService`` and
``file_service.FileService`` already call, plus authorized viewing and
chain verification.

Design: HMAC-SHA256 hash chain
------------------------------
Each row stores ``prev_mac`` (the previous row's MAC) and
``mac = HMAC-SHA256(audit_key, canonical(seq, ts, actor, action, outcome,
file_id, details, prev_mac))``. Sequence numbers are contiguous from 1.

- Editing any field of a row breaks that row's MAC.
- Deleting or re-ordering rows breaks the sequence and the ``prev_mac`` link.
- Forging a replacement row needs ``audit_key``, which is stored in the
  ``keys/`` directory, **not in the database**.
- ``keys/audit.head`` records the latest ``seq`` and MAC after every write,
  so deleting rows from the end of the table (truncation) is detected unless
  the attacker can also edit the head file. New rows are numbered after the
  anchor, so a truncation gap stays detectable after later writes.

Limitations (also in docs/KNOWN_LIMITATIONS.md): an attacker who can read the
key file can recompute a valid chain; an attacker with write access to both
the database and the head file can truncate undetected; a compromised OS or
running process defeats all of this. The log is tamper-*evident*, not
tamper-proof.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import secrets
import time
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from file_service import StorageError

KEY_BYTES = 32
GENESIS_MAC = "0" * 64
MAX_FIELD_LEN = 200

_log = logging.getLogger(__name__)


@dataclass(frozen=True)
class ChainStatus:
    """Result of verifying the audit chain."""

    ok: bool
    checked: int
    first_bad_seq: int | None = None
    reason: str = ""


def _clean(value: Any, limit: int = MAX_FIELD_LEN) -> str | None:
    """Make a value safe to store/show: text only, no control characters, bounded."""
    if value is None:
        return None
    text = str(value)
    text = "".join(" " if unicodedata.category(ch).startswith("C") else ch for ch in text)
    return text[:limit]


def _canonical(
    seq: int,
    ts: float,
    actor: str | None,
    action: str,
    outcome: str,
    file_id: str | None,
    details: str | None,
    prev_mac: str,
) -> bytes:
    return json.dumps(
        [seq, repr(float(ts)), actor, action, outcome, file_id, details, prev_mac],
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("ascii")


def _write_atomic(path: Path, data: bytes, mode: int = 0o600) -> None:
    tmp = path.with_name(f".{path.name}.{secrets.token_hex(4)}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), mode)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
    except OSError:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def load_or_create_key(path: Path) -> bytes:
    """Load the audit HMAC key, creating a random one on first run."""
    path = Path(path)
    if path.exists():
        data = path.read_bytes()
        if len(data) != KEY_BYTES:
            raise StorageError("audit key file is invalid")
        return data
    key = secrets.token_bytes(KEY_BYTES)
    path.parent.mkdir(parents=True, exist_ok=True)
    _write_atomic(path, key)
    return key


class AuditLog:
    """HMAC-chained audit log stored in SQLite, keyed by a file outside the DB."""

    def __init__(
        self,
        db: Any,
        key_path: str | Path,
        head_path: str | Path,
        *,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.db = db
        self.head_path = Path(head_path)
        self._key = load_or_create_key(Path(key_path))
        self.clock = clock
        self.auth: Any = None

    def attach_auth(self, auth: Any) -> None:
        """Wire in AuthService after construction (auth itself needs this log)."""
        self.auth = auth

    # --------------------------------------------------------------- write
    def _mac(
        self,
        seq: int,
        ts: float,
        actor: str | None,
        action: str,
        outcome: str,
        file_id: str | None,
        details: str | None,
        prev_mac: str,
    ) -> str:
        msg = _canonical(seq, ts, actor, action, outcome, file_id, details, prev_mac)
        return hmac.new(self._key, msg, hashlib.sha256).hexdigest()

    def record_event(
        self,
        actor_id: str | None,
        action: str,
        outcome: str,
        file_id: str | None = None,
        details: str | None = None,
    ) -> None:
        """Append one chained record (interface used by auth and file services)."""
        actor = _clean(actor_id, 64)
        action_c = _clean(action, 40) or "unknown"
        outcome_c = _clean(outcome, 40) or "unknown"
        file_c = _clean(file_id, 64)
        details_c = _clean(details)
        ts = float(self.clock())
        with self.db.transaction() as conn:
            last = self.db.last_audit_row(conn)
            seq = (int(last["seq"]) + 1) if last else 1
            head = self._read_head()
            if head is not None and head[0] >= seq:
                # The table is shorter than the anchor says (truncation). Keep
                # numbering after the anchor so the gap stays visible forever.
                seq = head[0] + 1
            prev = str(last["mac"]) if last else GENESIS_MAC
            mac = self._mac(seq, ts, actor, action_c, outcome_c, file_c, details_c, prev)
            self.db.insert_audit_row(
                conn,
                {
                    "seq": seq,
                    "ts": ts,
                    "actor_id": actor,
                    "action": action_c,
                    "outcome": outcome_c,
                    "file_id": file_c,
                    "details": details_c,
                    "prev_mac": prev,
                    "mac": mac,
                },
            )
        try:
            _write_atomic(self.head_path, f"{seq}:{mac}".encode("ascii"))
        except OSError:
            _log.warning("audit head anchor could not be updated")

    # -------------------------------------------------------------- verify
    def _read_head(self) -> tuple[int, str] | None:
        try:
            raw = self.head_path.read_text(encoding="ascii").strip()
            seq_s, mac = raw.split(":", 1)
            return int(seq_s), mac
        except FileNotFoundError:
            return None
        except (OSError, ValueError):
            return (-1, "")

    def check_chain(self) -> ChainStatus:
        """Verify every row. Internal use and tests; GUI goes through verify_chain."""
        expected_seq = 1
        prev = GENESIS_MAC
        checked = 0
        last_mac = None
        for row in self.db.iter_audit_rows():
            seq = int(row["seq"])
            if seq != expected_seq:
                return ChainStatus(
                    False, checked, expected_seq, "a record is missing or out of order"
                )
            if not hmac.compare_digest(str(row["prev_mac"]), prev):
                return ChainStatus(False, checked, seq, "the link to the previous record is broken")
            mac = self._mac(
                seq,
                float(row["ts"]),
                row["actor_id"],
                row["action"],
                row["outcome"],
                row["file_id"],
                row["details"],
                str(row["prev_mac"]),
            )
            if not hmac.compare_digest(mac, str(row["mac"])):
                return ChainStatus(False, checked, seq, "the record was modified")
            prev = str(row["mac"])
            last_mac = prev
            checked += 1
            expected_seq += 1
        head = self._read_head()
        if head is None:
            if checked:
                return ChainStatus(False, checked, None, "the audit head anchor is missing")
        elif head[0] != checked or not hmac.compare_digest(head[1], last_mac or ""):
            if head[0] > checked:
                return ChainStatus(
                    False, checked, checked + 1, "records were removed from the end of the log"
                )
            return ChainStatus(False, checked, None, "the audit head anchor does not match the log")
        return ChainStatus(True, checked)

    # ----------------------------------------------------- authorized views
    def _require_view(self, session_token: str):
        if self.auth is None:
            raise StorageError("audit viewer is not configured")
        return self.auth.require_permission(session_token, "view_audit")

    def view_audit_log(
        self,
        session_token: str,
        *,
        limit: int = 500,
        action: str | None = None,
        outcome: str | None = None,
    ) -> list[dict[str, Any]]:
        """Audit rows for Admin/Auditor (RBAC 'view_audit'). Never includes MACs or secrets."""
        ctx = self._require_view(session_token)
        rows = self.db.query_audit(limit=limit, action=action or None, outcome=outcome or None)
        self.record_event(ctx.user_id, "view_audit", "success")
        return [
            {k: r[k] for k in ("seq", "ts", "actor_id", "action", "outcome", "file_id", "details")}
            for r in rows
        ]

    def verify_chain(self, session_token: str) -> ChainStatus:
        """Authorized chain verification for the GUI; the check itself is audited."""
        ctx = self._require_view(session_token)
        status = self.check_chain()
        self.record_event(
            ctx.user_id,
            "verify_audit",
            "success" if status.ok else "integrity_failure",
            details=f"checked={status.checked}"
            + ("" if status.ok else f" first_bad={status.first_bad_seq}"),
        )
        return status
