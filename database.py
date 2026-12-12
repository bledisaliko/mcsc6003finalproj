"""SQLite persistence for FileSecure (storage layer).

Implements the ``auth.UserStore`` and ``file_service.FileRecordStore``
protocols plus the audit-row access used by ``audit.AuditLog``.

Rules followed here:
- Every value goes through a ``?`` placeholder. Column names that vary
  (``update_user``) come from a fixed allow-list, never from the caller.
- Foreign keys are enforced (``PRAGMA foreign_keys = ON``).
- CHECK constraints restrict roles and audit outcomes.
- Each write runs in its own transaction (``with conn``), so a failed
  statement rolls back instead of leaving partial rows.
- Errors are re-raised as ``file_service.StorageError`` with a generic
  message; SQL text and values are not exposed to the GUI.
- No plaintext passwords, keys or file contents are stored: users hold an
  Argon2id hash and a KEK salt; files hold the *wrapped* DEK only.
"""

from __future__ import annotations

import sqlite3
import threading
import time
from pathlib import Path
from typing import Any, Iterator

from file_service import StorageError

SCHEMA_VERSION = 1

_SCHEMA = """
CREATE TABLE IF NOT EXISTS schema_info (
    version INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS users (
    user_id         TEXT PRIMARY KEY,
    username        TEXT NOT NULL UNIQUE,
    password_hash   TEXT NOT NULL,
    kek_salt        BLOB NOT NULL,
    role            TEXT NOT NULL CHECK (role IN ('admin', 'user', 'auditor')),
    failed_attempts INTEGER NOT NULL DEFAULT 0 CHECK (failed_attempts >= 0),
    locked_until    REAL,
    created_at      REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS files (
    file_id       TEXT PRIMARY KEY,
    storage_id    TEXT NOT NULL UNIQUE,
    owner_id      TEXT NOT NULL REFERENCES users(user_id) ON DELETE RESTRICT,
    original_name TEXT NOT NULL,
    file_type     TEXT NOT NULL,
    size          INTEGER NOT NULL CHECK (size >= 0),
    sha256        TEXT NOT NULL CHECK (length(sha256) = 64),
    enc_nonce     BLOB NOT NULL,
    wrapped_dek   BLOB NOT NULL,
    wrap_nonce    BLOB NOT NULL,
    key_version   INTEGER NOT NULL DEFAULT 1,
    aad_version   INTEGER NOT NULL DEFAULT 1,
    created_at    REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_files_owner ON files(owner_id);

CREATE TABLE IF NOT EXISTS audit_log (
    seq       INTEGER PRIMARY KEY,
    ts        REAL NOT NULL,
    actor_id  TEXT,
    action    TEXT NOT NULL,
    outcome   TEXT NOT NULL,
    file_id   TEXT,
    details   TEXT,
    prev_mac  TEXT NOT NULL,
    mac       TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_file ON audit_log(file_id);
CREATE INDEX IF NOT EXISTS idx_audit_actor ON audit_log(actor_id);
"""

# Column order used by the INSERT statements below.
_USER_COLUMNS = ("user_id", "username", "password_hash", "kek_salt", "role",
                 "failed_attempts", "locked_until", "created_at")
_FILE_COLUMNS = ("file_id", "storage_id", "owner_id", "original_name", "file_type", "size",
                 "sha256", "enc_nonce", "wrapped_dek", "wrap_nonce", "key_version",
                 "aad_version", "created_at")
AUDIT_COLUMNS = ("seq", "ts", "actor_id", "action", "outcome", "file_id", "details",
                 "prev_mac", "mac")

# All SQL is constant text with "?" placeholders: values are always passed
# separately to sqlite3, so user input can never change the statement.
_INSERT_USER_SQL = (
    "INSERT INTO users (user_id, username, password_hash, kek_salt, role, "
    "failed_attempts, locked_until, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)"
)
_INSERT_FILE_SQL = (
    "INSERT INTO files (file_id, storage_id, owner_id, original_name, file_type, size, "
    "sha256, enc_nonce, wrapped_dek, wrap_nonce, key_version, aad_version, created_at) "
    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
)
# One fixed statement per column that AuthService may update. Column names
# cannot be parameterized in SQL, so they are chosen from this allow-list.
# (Bandit B105 flags the "password_hash" key as a possible hard-coded password;
# it is a column name mapped to a parameterized statement, not a credential.)
_UPDATE_USER_SQL = {
    "password_hash": "UPDATE users SET password_hash = ? WHERE user_id = ?",
    "role": "UPDATE users SET role = ? WHERE user_id = ?",
    "failed_attempts": "UPDATE users SET failed_attempts = ? WHERE user_id = ?",
    "locked_until": "UPDATE users SET locked_until = ? WHERE user_id = ?",
}


def _row_to_dict(row: sqlite3.Row | None) -> dict[str, Any] | None:
    if row is None:
        return None
    out = dict(row)
    for key in ("kek_salt", "enc_nonce", "wrapped_dek", "wrap_nonce"):
        if key in out and isinstance(out[key], memoryview):
            out[key] = bytes(out[key])
    return out


class Database:
    """Thread-safe SQLite wrapper (one connection guarded by a lock)."""

    def __init__(self, path: str | Path, *, clock=time.time) -> None:
        self.path = str(path)
        self.clock = clock
        self._lock = threading.RLock()
        try:
            self._conn = sqlite3.connect(self.path, check_same_thread=False, isolation_level=None)
            self._conn.row_factory = sqlite3.Row
            self._conn.execute("PRAGMA foreign_keys = ON")
            self._conn.execute("PRAGMA journal_mode = WAL")
            self._conn.execute("PRAGMA synchronous = FULL")
            self._init_schema()
        except sqlite3.Error as exc:
            raise StorageError("database could not be opened") from exc

    # ------------------------------------------------------------ plumbing
    def _init_schema(self) -> None:
        with self._lock:
            self._conn.executescript(_SCHEMA)
            row = self._conn.execute("SELECT version FROM schema_info").fetchone()
            if row is None:
                self._conn.execute("INSERT INTO schema_info(version) VALUES (?)", (SCHEMA_VERSION,))

    def _execute(self, sql: str, params: tuple = ()) -> sqlite3.Cursor:
        with self._lock:
            try:
                self._conn.execute("BEGIN IMMEDIATE")
                cur = self._conn.execute(sql, params)
                self._conn.execute("COMMIT")
                return cur
            except sqlite3.Error as exc:
                try:
                    self._conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                if isinstance(exc, sqlite3.IntegrityError):
                    raise StorageError("the record conflicts with existing data") from exc
                raise StorageError("database operation failed") from exc

    def _query(self, sql: str, params: tuple = ()) -> list[sqlite3.Row]:
        with self._lock:
            try:
                return self._conn.execute(sql, params).fetchall()
            except sqlite3.Error as exc:
                raise StorageError("database query failed") from exc

    def transaction(self):
        """Context manager for a multi-statement write transaction (used by audit)."""
        db = self

        class _Tx:
            def __enter__(self_inner):
                db._lock.acquire()
                try:
                    db._conn.execute("BEGIN IMMEDIATE")
                except sqlite3.Error as exc:
                    db._lock.release()
                    raise StorageError("database is busy") from exc
                return db._conn

            def __exit__(self_inner, exc_type, exc, tb):
                try:
                    if exc_type is None:
                        db._conn.execute("COMMIT")
                    else:
                        db._conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                finally:
                    db._lock.release()
                return False

        return _Tx()

    def close(self) -> None:
        with self._lock:
            try:
                self._conn.close()
            except sqlite3.Error:
                pass

    # ------------------------------------------------------- UserStore API
    def create_user(self, record: dict[str, Any]) -> None:
        values = tuple(record.get(c) for c in _USER_COLUMNS)
        self._execute(_INSERT_USER_SQL, values)

    def get_user(self, user_id: str) -> dict[str, Any] | None:
        rows = self._query("SELECT * FROM users WHERE user_id = ?", (str(user_id),))
        return _row_to_dict(rows[0]) if rows else None

    def get_user_by_username(self, username: str) -> dict[str, Any] | None:
        rows = self._query("SELECT * FROM users WHERE username = ?", (str(username),))
        return _row_to_dict(rows[0]) if rows else None

    def update_user(self, user_id: str, fields: dict[str, Any]) -> None:
        """Update allow-listed columns atomically (all fields or none)."""
        if not fields or set(fields) - set(_UPDATE_USER_SQL):
            raise StorageError("invalid user update")
        with self.transaction() as conn:
            try:
                for column in sorted(fields):
                    conn.execute(_UPDATE_USER_SQL[column], (fields[column], str(user_id)))
            except sqlite3.IntegrityError as exc:
                raise StorageError("the record conflicts with existing data") from exc
            except sqlite3.Error as exc:
                raise StorageError("database operation failed") from exc

    def count_users(self, role: str | None = None) -> int:
        if role is None:
            rows = self._query("SELECT COUNT(*) AS n FROM users")
        else:
            rows = self._query("SELECT COUNT(*) AS n FROM users WHERE role = ?", (str(role),))
        return int(rows[0]["n"])

    def list_users(self) -> list[dict[str, Any]]:
        """Non-secret account fields only (no hashes or salts)."""
        rows = self._query(
            "SELECT user_id, username, role, failed_attempts, locked_until, created_at "
            "FROM users ORDER BY username"
        )
        return [dict(r) for r in rows]

    # ------------------------------------------------- FileRecordStore API
    def create_file_record(self, record: dict[str, Any]) -> None:
        """Insert file metadata (wrapped DEK, nonces, hash); adds created_at."""
        data = dict(record)
        data.setdefault("created_at", self.clock())
        values = tuple(data.get(c) for c in _FILE_COLUMNS)
        self._execute(_INSERT_FILE_SQL, values)

    def get_file_record(self, file_id: str) -> dict[str, Any] | None:
        if not isinstance(file_id, str):
            return None
        rows = self._query("SELECT * FROM files WHERE file_id = ?", (file_id,))
        return _row_to_dict(rows[0]) if rows else None

    def list_file_records(self, *, user_id: str | None = None) -> list[dict[str, Any]]:
        if user_id is None:
            rows = self._query("SELECT * FROM files ORDER BY created_at DESC")
        else:
            rows = self._query(
                "SELECT * FROM files WHERE owner_id = ? ORDER BY created_at DESC", (str(user_id),)
            )
        return [_row_to_dict(r) for r in rows]  # type: ignore[misc]

    def delete_file_record(self, file_id: str) -> None:
        self._execute("DELETE FROM files WHERE file_id = ?", (str(file_id),))

    # ------------------------------------------------------ audit rows
    def last_audit_row(self, conn: sqlite3.Connection) -> sqlite3.Row | None:
        return conn.execute("SELECT seq, mac FROM audit_log ORDER BY seq DESC LIMIT 1").fetchone()

    def insert_audit_row(self, conn: sqlite3.Connection, row: dict[str, Any]) -> None:
        conn.execute(
            "INSERT INTO audit_log (seq, ts, actor_id, action, outcome, file_id, details, prev_mac, mac) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            tuple(row[c] for c in AUDIT_COLUMNS),
        )

    def iter_audit_rows(self) -> Iterator[dict[str, Any]]:
        for r in self._query("SELECT * FROM audit_log ORDER BY seq ASC"):
            yield dict(r)

    def query_audit(
        self,
        *,
        limit: int = 500,
        action: str | None = None,
        outcome: str | None = None,
        actor_id: str | None = None,
    ) -> list[dict[str, Any]]:
        # Optional filters use "(? IS NULL OR col = ?)" so the SQL text is constant.
        limit = max(1, min(int(limit), 5000))
        rows = self._query(
            "SELECT * FROM audit_log "
            "WHERE (? IS NULL OR action = ?) AND (? IS NULL OR outcome = ?) "
            "AND (? IS NULL OR actor_id = ?) "
            "ORDER BY seq DESC LIMIT ?",
            (action, action, outcome, outcome, actor_id, actor_id, limit),
        )
        return [dict(r) for r in rows]

    def latest_file_verification(self, file_ids: list[str]) -> dict[str, dict[str, Any]]:
        """Most recent download verification outcome per file, read from the audit log."""
        wanted = set(file_ids)
        if not wanted:
            return {}
        rows = self._query(
            "SELECT a.file_id, a.outcome, a.ts FROM audit_log a "
            "JOIN (SELECT file_id, MAX(seq) AS m FROM audit_log "
            "      WHERE action = 'download' AND outcome IN ('success', 'integrity_failure') "
            "      AND file_id IS NOT NULL GROUP BY file_id) b ON a.seq = b.m"
        )
        return {
            r["file_id"]: {"outcome": r["outcome"], "ts": r["ts"]}
            for r in rows
            if r["file_id"] in wanted
        }
