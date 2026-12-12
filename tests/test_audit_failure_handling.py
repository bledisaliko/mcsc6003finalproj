"""Failure-handling tests for the audit policy and upload/delete cleanup (final phase).

They inject faults into the real stack (SQLite, vault, HMAC audit log,
AuthService, FileService) to check that FileSecure fails closed when a
mandatory audit record cannot be written, preserves the original error when
cleanup fails, and never logs secrets.
"""

from __future__ import annotations

import logging

import pytest

from app_context import FileSecureApp, build_app
from auth import KdfParams
from file_service import AuditUnavailable, PermissionDenied, StorageError

FAST = KdfParams(time_cost=1, memory_cost=8 * 1024, parallelism=1)
PASSWORD = "Us3r-Passphrase!"
CONTENT = b"synthetic audit-failure test content\n" * 20


class FlakyAudit:
    """Wraps the real AuditLog and fails for chosen (action, outcome) pairs."""

    def __init__(self, real, fail_on: set[tuple[str, str]]) -> None:
        self.real = real
        self.fail_on = fail_on

    def record_event(self, actor_id, action, outcome, file_id=None, details=None):
        if (action, outcome) in self.fail_on or ("*", "*") in self.fail_on:
            raise OSError("simulated audit storage failure")
        self.real.record_event(actor_id, action, outcome, file_id=file_id, details=details)


@pytest.fixture
def env(tmp_path):
    app = build_app(tmp_path / "data", password_params=FAST, kek_params=FAST)
    app.register("alice", PASSWORD)
    app.register("bob", PASSWORD)
    sample = tmp_path / "doc.txt"
    sample.write_bytes(CONTENT)
    yield {
        "app": app,
        "tmp": tmp_path,
        "sample": sample,
        "alice": app.login("alice", PASSWORD),
        "bob": app.login("bob", PASSWORD),
    }
    app.close()


def _break_audit(app, *pairs):
    app.files.audit = FlakyAudit(app.audit, set(pairs))


def _vault_files(app):
    return sorted(p.name for p in app.paths.vault_dir.iterdir() if not p.name.startswith("."))


def test_upload_rolled_back_when_success_cannot_be_audited(env, caplog):
    app = env["app"]
    _break_audit(app, ("upload", "success"))
    with caplog.at_level(logging.ERROR, logger="file_service"):
        with pytest.raises(AuditUnavailable):
            app.upload_file(env["alice"], str(env["sample"]))
    assert app.db.list_file_records() == []
    assert _vault_files(app) == []
    assert "audit write failed" in caplog.text


def test_download_not_released_when_success_cannot_be_audited(env):
    app = env["app"]
    meta = app.upload_file(env["alice"], str(env["sample"]))
    _break_audit(app, ("download", "success"))
    dest = env["tmp"] / "out.txt"
    with pytest.raises(AuditUnavailable):
        app.download_file(env["alice"], meta["file_id"], str(dest))
    assert not dest.exists()
    assert not (env["tmp"] / "out.txt.tmp").exists()


def test_delete_restored_when_success_cannot_be_audited(env):
    app = env["app"]
    meta = app.upload_file(env["alice"], str(env["sample"]))
    _break_audit(app, ("delete", "success"))
    with pytest.raises(AuditUnavailable):
        app.delete_file(env["alice"], meta["file_id"])
    assert app.db.get_file_record(meta["file_id"]) is not None
    app.files.audit = app.audit  # audit available again: the file is intact
    out = env["tmp"] / "after.txt"
    app.download_file(env["alice"], meta["file_id"], str(out))
    assert out.read_bytes() == CONTENT


def test_failure_audit_error_does_not_mask_original_error(env, caplog):
    app = env["app"]
    meta = app.upload_file(env["alice"], str(env["sample"]))
    _break_audit(app, ("download", "failure"))
    with caplog.at_level(logging.ERROR, logger="file_service"):
        with pytest.raises(PermissionDenied):
            app.download_file(env["bob"], meta["file_id"], str(env["tmp"] / "x.txt"))
    assert "action=download outcome=failure" in caplog.text


def test_metadata_failure_removes_ciphertext(env, monkeypatch):
    app = env["app"]

    def fail_insert(record):
        raise StorageError("simulated metadata failure")

    monkeypatch.setattr(app.db, "create_file_record", fail_insert)
    with pytest.raises(StorageError, match="metadata"):
        app.upload_file(env["alice"], str(env["sample"]))
    assert _vault_files(app) == []
    assert ("upload", "failure") in {(r["action"], r["outcome"]) for r in app.db.query_audit()}


def test_metadata_and_cleanup_failure_keeps_original_error_and_records_orphan(
    env, monkeypatch, caplog
):
    app = env["app"]
    monkeypatch.setattr(
        app.db,
        "create_file_record",
        lambda record: (_ for _ in ()).throw(StorageError("simulated")),
    )
    monkeypatch.setattr(
        app.vault, "delete_ciphertext", lambda sid: (_ for _ in ()).throw(OSError("simulated"))
    )
    with caplog.at_level(logging.WARNING, logger="file_service"):
        with pytest.raises(StorageError, match="failed to store file metadata"):
            app.upload_file(env["alice"], str(env["sample"]))
    orphans = _vault_files(app)
    assert len(orphans) == 1 and orphans[0] in caplog.text
    events = app.db.query_audit(action="upload", outcome="cleanup_failure")
    assert events and events[0]["details"] == f"orphan={orphans[0]}"


def test_delete_with_ciphertext_cleanup_failure_is_recorded(env, monkeypatch):
    app = env["app"]
    meta = app.upload_file(env["alice"], str(env["sample"]))
    monkeypatch.setattr(
        app.vault, "delete_ciphertext", lambda sid: (_ for _ in ()).throw(OSError("simulated"))
    )
    app.delete_file(env["alice"], meta["file_id"])
    assert app.db.get_file_record(meta["file_id"]) is None  # no wrapped key left: blob unreadable
    events = app.db.query_audit(action="delete")
    assert {e["outcome"] for e in events} >= {"success", "cleanup_failure"}


def test_audit_failure_logs_contain_no_secrets(env, caplog):
    app = env["app"]
    _break_audit(app, ("*", "*"))
    with caplog.at_level(logging.DEBUG):
        with pytest.raises(AuditUnavailable):
            app.upload_file(env["alice"], str(env["sample"]))
    for secret in (PASSWORD, env["alice"], CONTENT[:20].decode()):
        assert secret not in caplog.text


def test_gui_message_for_audit_unavailable():
    msg = FileSecureApp.error_message(AuditUnavailable("x"))
    assert "audit log" in msg and "not completed" in msg
