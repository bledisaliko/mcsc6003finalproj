"""End-to-end integration and security tests for FileSecure (Bledar).

Every test builds the real application (SQLite DB, vault, HMAC audit log,
AuthService, FileService) in an isolated temporary data directory, so the
demonstration database is never touched. Argon2 cost is lowered only to
keep the suite fast; the algorithm and code paths are the production ones.

Test names carry the IDs used in docs/TEST_RESULTS.md (FTxx / STxx).
"""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from app_context import build_app
from auth import AccountLocked, KdfParams, SessionExpired
from file_service import (
    AuthError,
    IntegrityFailure,
    PermissionDenied,
    StorageError,
    ValidationError,
)

FAST = KdfParams(time_cost=1, memory_cost=8 * 1024, parallelism=1)
ADMIN_PW = "Adm1n-Passphrase!"
USER_PW = "Us3r-Passphrase!"
AUD_PW = "Aud1t-Passphrase!"
SECRET = b"Quarterly synthetic report: FileSecure test content 42\n" * 50


class Clock:
    def __init__(self, t: float = 1_000_000.0):
        self.t = t

    def __call__(self) -> float:
        return self.t


def make_app(tmp_path: Path, clock: Clock | None = None):
    kwargs = {"password_params": FAST, "kek_params": FAST}
    if clock is not None:
        kwargs["clock"] = clock
    return build_app(tmp_path / "data", **kwargs)


@pytest.fixture
def env(tmp_path):
    clock = Clock()
    app = make_app(tmp_path, clock)
    app.bootstrap_admin("root", ADMIN_PW)
    admin = app.login("root", ADMIN_PW)
    app.register("alice", USER_PW)
    app.register("bob", USER_PW)
    app.create_user(admin, "carol", AUD_PW, "auditor")
    sample = tmp_path / "report.txt"
    sample.write_bytes(SECRET)
    yield {
        "app": app,
        "clock": clock,
        "tmp": tmp_path,
        "admin": admin,
        "sample": sample,
        "alice": app.login("alice", USER_PW),
        "bob": app.login("bob", USER_PW),
        "carol": app.login("carol", AUD_PW),
    }
    app.close()


def actions(app, **kw):
    return [(r["action"], r["outcome"]) for r in app.db.query_audit(limit=5000, **kw)]


# --------------------------------------------------------------- functional
def test_FT01_register_valid_standard_user(env):
    app = env["app"]
    user = app.register("dave", USER_PW)
    assert user["role"] == "user"
    row = app.db.get_user_by_username("dave")
    assert row["role"] == "user"
    assert row["password_hash"].startswith("$argon2id$")
    assert USER_PW not in row["password_hash"]


def test_FT02_duplicate_registration_rejected(env):
    with pytest.raises(ValidationError):
        env["app"].register("alice", USER_PW)
    with pytest.raises(ValidationError):
        env["app"].register("ALICE", USER_PW)  # case-insensitive usernames


def test_FT03_successful_login(env):
    info = env["app"].session_info(env["alice"])
    assert info["username"] == "alice" and info["role"] == "user"
    assert ("login", "success") in actions(env["app"])


def test_FT04_incorrect_credentials_rejected(env):
    with pytest.raises(AuthError) as e1:
        env["app"].login("alice", "Wrong-Passphrase1!")
    with pytest.raises(AuthError) as e2:
        env["app"].login("nobody", "Wrong-Passphrase1!")
    assert str(e1.value) == str(e2.value)  # no username enumeration


def test_FT05_logout(env):
    app = env["app"]
    assert app.logout(env["alice"]) is True
    with pytest.raises(AuthError):
        app.session_info(env["alice"])
    assert ("logout", "success") in actions(app)


def test_FT06_FT07_upload_and_vault_holds_ciphertext_only(env):
    app = env["app"]
    meta = app.upload_file(env["alice"], str(env["sample"]))
    record = app.db.get_file_record(meta["file_id"])
    blob = app.vault.path_for(record["storage_id"]).read_bytes()
    assert blob != SECRET and SECRET[:40] not in blob
    assert len(blob) == len(SECRET) + 16  # GCM tag appended
    assert record["wrapped_dek"] and len(record["wrapped_dek"]) == 48
    # Nothing in the DB file or vault contains the plaintext.
    for p in list(app.paths.vault_dir.iterdir()) + [app.paths.db_file]:
        assert SECRET[:40] not in p.read_bytes()
    assert ("upload", "success") in actions(app)


def test_FT08_FT09_download_matches_original(env):
    app = env["app"]
    meta = app.upload_file(env["alice"], str(env["sample"]))
    out = env["tmp"] / "out.txt"
    app.download_file(env["alice"], meta["file_id"], str(out))
    assert out.read_bytes() == SECRET
    listed = app.list_files(env["alice"])
    assert listed[0]["integrity"] == "Verified"


def test_FT10_delete(env):
    app = env["app"]
    meta = app.upload_file(env["alice"], str(env["sample"]))
    storage_id = app.db.get_file_record(meta["file_id"])["storage_id"]
    app.delete_file(env["alice"], meta["file_id"])
    assert app.db.get_file_record(meta["file_id"]) is None
    assert not app.vault.exists(storage_id)
    assert app.list_files(env["alice"]) == []


def test_FT11_listing_is_permission_filtered(env):
    app = env["app"]
    a = app.upload_file(env["alice"], str(env["sample"]))
    b = app.upload_file(env["bob"], str(env["sample"]))
    alice_ids = {f["file_id"] for f in app.list_files(env["alice"])}
    assert alice_ids == {a["file_id"]}
    all_ids = {a["file_id"], b["file_id"]}
    assert {f["file_id"] for f in app.list_files(env["admin"])} == all_ids
    assert {f["file_id"] for f in app.list_files(env["carol"])} == all_ids
    first = app.list_files(env["admin"])[0]
    assert first["owner"] in {"alice", "bob"} and first["created_at"]
    assert "wrapped_dek" not in first and "sha256" not in first


def test_FT12_admin_role(env):
    app, admin = env["app"], env["admin"]
    meta = app.upload_file(admin, str(env["sample"]))
    app.download_file(admin, meta["file_id"], str(env["tmp"] / "a.txt"))
    bob_file = app.upload_file(env["bob"], str(env["sample"]))
    app.delete_file(admin, bob_file["file_id"])  # admin may delete any file
    assert app.view_audit_log(admin)
    assert {u["username"] for u in app.list_users(admin)} >= {"root", "alice", "bob", "carol"}
    app.set_role(admin, "bob", "auditor")
    assert app.db.get_user_by_username("bob")["role"] == "auditor"


def test_FT13_standard_user_role(env):
    app, alice = env["app"], env["alice"]
    meta = app.upload_file(alice, str(env["sample"]))
    app.download_file(alice, meta["file_id"], str(env["tmp"] / "x.txt"))
    with pytest.raises(PermissionDenied):
        app.view_audit_log(alice)
    with pytest.raises(PermissionDenied):
        app.list_users(alice)
    app.delete_file(alice, meta["file_id"])


def test_FT14_auditor_role_is_read_only(env):
    app, carol = env["app"], env["carol"]
    meta = app.upload_file(env["alice"], str(env["sample"]))
    assert app.list_files(carol)
    assert app.view_audit_log(carol)
    assert app.verify_audit_log(carol).ok
    with pytest.raises(PermissionDenied):
        app.upload_file(carol, str(env["sample"]))
    with pytest.raises(PermissionDenied):
        app.download_file(carol, meta["file_id"], str(env["tmp"] / "c.txt"))
    with pytest.raises(PermissionDenied):
        app.delete_file(carol, meta["file_id"])
    with pytest.raises(PermissionDenied):
        app.list_users(carol)


def test_FT15_audit_records_generated(env):
    app = env["app"]
    meta = app.upload_file(env["alice"], str(env["sample"]))
    app.download_file(env["alice"], meta["file_id"], str(env["tmp"] / "o.txt"))
    app.delete_file(env["alice"], meta["file_id"])
    got = set(actions(app))
    for expected in [
        ("register", "success"),
        ("bootstrap_admin", "success"),
        ("create_user", "success"),
        ("login", "success"),
        ("upload", "success"),
        ("download", "success"),
        ("delete", "success"),
    ]:
        assert expected in got
    for row in app.db.query_audit(limit=5000):
        text = " ".join(str(v) for v in row.values())
        assert USER_PW not in text and env["alice"] not in text


def test_FT16_FT17_restart_preserves_records_and_files_decrypt(tmp_path):
    app = make_app(tmp_path)
    app.register("alice", USER_PW)
    sample = tmp_path / "keep.txt"
    sample.write_bytes(SECRET)
    token = app.login("alice", USER_PW)
    meta = app.upload_file(token, str(sample))
    app.close()

    app2 = make_app(tmp_path)  # fresh process state, same data directory
    with pytest.raises(AuthError):
        app2.list_files(token)  # old in-memory session is gone
    token2 = app2.login("alice", USER_PW)
    assert [f["file_id"] for f in app2.list_files(token2)] == [meta["file_id"]]
    out = tmp_path / "after_restart.txt"
    app2.download_file(token2, meta["file_id"], str(out))
    assert out.read_bytes() == SECRET
    assert app2.audit.check_chain().ok
    app2.close()


# ----------------------------------------------------------------- security
def test_ST01_lockout_after_repeated_failures(env):
    app = env["app"]
    for _ in range(5):
        with pytest.raises(AuthError):
            app.login("alice", "Wrong-Passphrase1!")
    with pytest.raises(AccountLocked):
        app.login("alice", USER_PW)  # correct password refused while locked
    assert ("lockout", "success") in actions(app)
    users = {u["username"]: u for u in app.list_users(env["admin"])}
    assert users["alice"]["status"] == "Locked"
    app.unlock_user(env["admin"], "alice")
    assert app.login("alice", USER_PW)


def test_ST02_invalid_sessions_rejected(env):
    app = env["app"]
    for bad in ["", "forged-token", env["alice"] + "x"]:
        with pytest.raises(AuthError):
            app.list_files(bad)
        with pytest.raises(AuthError):
            app.upload_file(bad, str(env["sample"]))


def test_ST03_expired_sessions_rejected(env):
    app, clock = env["app"], env["clock"]
    clock.t += 16 * 60  # past the 15-minute idle timeout
    with pytest.raises(SessionExpired):
        app.list_files(env["alice"])
    with pytest.raises(AuthError):
        app.list_files(env["alice"])
    assert ("session_expired", "success") in actions(app)


def test_ST04_ST05_cross_user_download_and_delete_denied(env):
    app = env["app"]
    meta = app.upload_file(env["alice"], str(env["sample"]))
    with pytest.raises(PermissionDenied):
        app.download_file(env["bob"], meta["file_id"], str(env["tmp"] / "steal.txt"))
    with pytest.raises(PermissionDenied):
        app.delete_file(env["bob"], meta["file_id"])
    assert not (env["tmp"] / "steal.txt").exists()
    assert app.db.get_file_record(meta["file_id"]) is not None
    assert ("download", "denied") in actions(app)


def test_ST06_role_escalation_denied(env):
    app = env["app"]
    with pytest.raises(PermissionDenied):
        app.set_role(env["alice"], "alice", "admin")
    with pytest.raises(PermissionDenied):
        app.create_user(env["alice"], "mallory", USER_PW, "admin")
    with pytest.raises(PermissionDenied):
        app.set_role(env["admin"], "root", "user")  # admin cannot change own role
    with pytest.raises(PermissionDenied):
        app.bootstrap_admin("second", ADMIN_PW)  # bootstrap refused once an admin exists
    assert app.db.get_user_by_username("alice")["role"] == "user"


@pytest.mark.parametrize(
    "name",
    [
        "..secret.txt",
        "a\x00b.txt",
        "CON.txt",
        ".hidden.txt",
        "bad;rm -rf.txt",
        "report.pdf.exe",
    ],
)
def test_ST07_malicious_filenames_rejected(env, name):
    app = env["app"]
    p = env["tmp"] / "mal"
    p.mkdir(exist_ok=True)
    try:
        f = p / name
        f.write_bytes(b"x")
    except (ValueError, OSError):
        pytest.skip("filename cannot exist on this filesystem")
    with pytest.raises(ValidationError):
        app.upload_file(env["alice"], str(f))
    assert list(app.paths.vault_dir.iterdir()) == []


@pytest.mark.parametrize(
    "storage_id", ["../../etc/passwd", "..\\..\\x", "blob_../x", "/abs/path", "blob_" + "g" * 32]
)
def test_ST08_path_traversal_rejected_by_vault(env, storage_id):
    with pytest.raises(StorageError):
        env["app"].vault.path_for(storage_id)


def test_ST09_sql_injection_inputs_handled(env):
    app = env["app"]
    for payload in ["alice' OR '1'='1", "x'; DROP TABLE users;--", "' UNION SELECT * FROM users--"]:
        with pytest.raises(AuthError):
            app.login(payload, USER_PW)
        with pytest.raises(ValidationError):
            app.register(payload, USER_PW)
        with pytest.raises(PermissionDenied):
            app.download_file(env["alice"], payload, str(env["tmp"] / "i.txt"))
        assert app.db.get_file_record(payload) is None
    assert app.db.count_users() == 4  # table intact
    assert app.list_files(env["alice"]) == []


def _tamper_blob(app, file_id, offset):
    record = app.db.get_file_record(file_id)
    path = app.vault.path_for(record["storage_id"])
    data = bytearray(path.read_bytes())
    data[offset] ^= 0x01
    path.write_bytes(bytes(data))


def test_ST10_modified_ciphertext_detected(env):
    app = env["app"]
    meta = app.upload_file(env["alice"], str(env["sample"]))
    _tamper_blob(app, meta["file_id"], 10)
    out = env["tmp"] / "t.txt"
    with pytest.raises(IntegrityFailure):
        app.download_file(env["alice"], meta["file_id"], str(out))
    assert not out.exists()  # no unverified plaintext released
    assert ("download", "integrity_failure") in actions(app)
    assert app.list_files(env["alice"])[0]["integrity"] == "FAILED"


def test_ST11_corrupted_gcm_tag_detected(env):
    app = env["app"]
    meta = app.upload_file(env["alice"], str(env["sample"]))
    _tamper_blob(app, meta["file_id"], -1)  # last byte = GCM tag
    with pytest.raises(IntegrityFailure):
        app.download_file(env["alice"], meta["file_id"], str(env["tmp"] / "t.txt"))


def test_ST12_file_substitution_detected(env):
    app = env["app"]
    a = app.upload_file(env["alice"], str(env["sample"]))
    other = env["tmp"] / "other.txt"
    other.write_bytes(b"different synthetic content")
    b = app.upload_file(env["alice"], str(other))
    ra, rb = app.db.get_file_record(a["file_id"]), app.db.get_file_record(b["file_id"])
    pa, pb = app.vault.path_for(ra["storage_id"]), app.vault.path_for(rb["storage_id"])
    pa.write_bytes(pb.read_bytes())  # swap B's ciphertext into A's slot
    with pytest.raises(IntegrityFailure):
        app.download_file(env["alice"], a["file_id"], str(env["tmp"] / "s.txt"))


def test_ST13_metadata_tampering_detected(env):
    app = env["app"]
    meta = app.upload_file(env["alice"], str(env["sample"]))
    conn = sqlite3.connect(app.paths.db_file)
    conn.execute(
        "UPDATE files SET original_name = 'renamed.txt' WHERE file_id = ?", (meta["file_id"],)
    )
    conn.commit()
    with pytest.raises(IntegrityFailure):
        app.download_file(env["alice"], meta["file_id"], str(env["tmp"] / "m.txt"))
    conn.execute(
        "UPDATE files SET original_name = 'report.txt', sha256 = ? WHERE file_id = ?",
        ("0" * 64, meta["file_id"]),
    )
    conn.commit()
    conn.close()
    with pytest.raises(IntegrityFailure):
        app.download_file(env["alice"], meta["file_id"], str(env["tmp"] / "m.txt"))


def test_ST14_disallowed_file_types_rejected(env):
    for name in ["tool.exe", "script.ps1", "macro.js", "noext"]:
        f = env["tmp"] / name
        f.write_bytes(b"synthetic")
        with pytest.raises(ValidationError):
            env["app"].upload_file(env["alice"], str(f))


def test_ST15_oversized_files_rejected(env):
    big = env["tmp"] / "big.txt"
    with open(big, "wb") as h:
        h.truncate(25 * 1024 * 1024 + 1)
    with pytest.raises(ValidationError):
        env["app"].upload_file(env["alice"], str(big))
    empty = env["tmp"] / "empty.txt"
    empty.write_bytes(b"")
    with pytest.raises(ValidationError):
        env["app"].upload_file(env["alice"], str(empty))


def test_ST16_audit_log_restricted(env):
    app = env["app"]
    with pytest.raises(PermissionDenied):
        app.view_audit_log(env["alice"])
    with pytest.raises(PermissionDenied):
        app.verify_audit_log(env["alice"])
    feed = app.recent_activity(env["alice"], limit=50)
    assert feed and all(r["user"] == "alice" for r in feed)  # own events only
    rows = app.view_audit_log(env["carol"])
    assert rows and "mac" not in rows[0] and "prev_mac" not in rows[0]


def test_ST17_audit_modification_detected(env):
    app = env["app"]
    assert app.audit.check_chain().ok
    conn = sqlite3.connect(app.paths.db_file)
    conn.execute(
        "UPDATE audit_log SET outcome = 'success' WHERE action = 'login' AND seq = "
        "(SELECT MIN(seq) FROM audit_log WHERE action = 'login')"
    )
    conn.execute("UPDATE audit_log SET actor_id = 'someone_else' WHERE seq = 3")
    conn.commit()
    conn.close()
    status = app.verify_audit_log(env["carol"])
    assert not status.ok and status.first_bad_seq is not None
    assert ("verify_audit", "integrity_failure") in actions(app)


def test_ST17b_audit_deletion_and_truncation_detected(env):
    app = env["app"]
    conn = sqlite3.connect(app.paths.db_file)
    conn.execute("DELETE FROM audit_log WHERE seq = 2")
    conn.commit()
    assert not app.audit.check_chain().ok
    conn.execute("DELETE FROM audit_log WHERE seq >= 2")  # truncate the tail
    conn.commit()
    conn.close()
    status = app.audit.check_chain()
    assert not status.ok and "end" in status.reason
    app.register("eve", USER_PW)  # a later write must not hide the gap
    assert not app.audit.check_chain().ok


def test_ST18_direct_service_calls_rejected(env):
    app = env["app"]
    meta = app.upload_file(env["alice"], str(env["sample"]))
    # Bypassing the GUI and calling the services directly still hits RBAC.
    with pytest.raises(PermissionDenied):
        app.files.download_file(env["carol"], meta["file_id"], str(env["tmp"] / "d.txt"))
    with pytest.raises(PermissionDenied):
        app.auth.require_permission(env["alice"], "manage_users")
    with pytest.raises(PermissionDenied):
        app.audit.view_audit_log(env["bob"])
    with pytest.raises(PermissionDenied):
        app.auth.require_permission(env["alice"], "not_an_action")


def test_ST19_logged_out_session_cannot_be_reused(env):
    app = env["app"]
    token = env["bob"]
    app.logout(token)
    for call in (
        lambda: app.list_files(token),
        lambda: app.upload_file(token, str(env["sample"])),
        lambda: app.recent_activity(token),
    ):
        with pytest.raises(AuthError):
            call()


def test_ST20_privileged_roles_not_self_assignable(env):
    import inspect

    app = env["app"]
    assert list(inspect.signature(app.register).parameters) == ["username", "password"]
    for reserved in ["admin", "administrator", "auditor", "root"]:
        with pytest.raises(ValidationError):
            app.register(reserved, USER_PW)


# ----------------------------------------------------------- storage layer
def test_db_constraints_and_parameterized_update(env):
    db = env["app"].db
    with pytest.raises(StorageError):
        db.update_user("x", {"role = 'admin' --": 1})  # column names are allow-listed
    with pytest.raises(StorageError):
        db.update_user(db.get_user_by_username("alice")["user_id"], {"role": "superuser"})  # CHECK
    conn = sqlite3.connect(env["app"].paths.db_file)
    assert conn.execute("PRAGMA foreign_key_list(files)").fetchall()
    conn.close()


def test_no_secrets_on_disk(env):
    app = env["app"]
    app.upload_file(env["alice"], str(env["sample"]))
    db_bytes = app.paths.db_file.read_bytes()
    for secret in (USER_PW, ADMIN_PW, env["alice"]):
        assert secret.encode() not in db_bytes
    assert app.paths.audit_key_file.parent != app.paths.db_file.parent


def test_ST07b_names_that_cannot_exist_on_disk_rejected_by_validator():
    import validation

    for name in ["a\x00b.txt", "../x.txt", "..\\x.txt", "x/y.txt"]:
        with pytest.raises(ValidationError):
            validation.validate_file(name, 10, "txt")
