from pathlib import Path

import pytest

from crypto import generate_key
from file_service import (
    AuthError,
    FileService,
    IntegrityFailure,
    NotFoundError,
    PermissionDenied,
    ValidationError,
)


class FakeAuth:
    def __init__(self, ctx=None, fail=False, deny=False):
        self.ctx = ctx or {"user_id": "u1", "role": "user", "kek": generate_key()}
        self.fail = fail
        self.deny = deny
        self.calls = []

    def require_permission(self, session_token, action, file_id=None):
        self.calls.append((session_token, action, file_id))
        if self.fail:
            raise AuthError("invalid session")
        if self.deny:
            raise PermissionDenied("denied")
        return self.ctx


class FakeValidator:
    def __init__(self, fail=False):
        self.fail = fail

    def validate_file(self, filename, size, file_type):
        if self.fail:
            raise ValidationError("bad file")
        if size <= 0:
            raise ValidationError("empty")
        if file_type not in {"txt", "pdf", "png", "bin"}:
            raise ValidationError("type not allowed")


class FakeStorage:
    def __init__(self):
        self.blobs = {}

    def save_ciphertext(self, storage_id, ciphertext):
        self.blobs[storage_id] = bytes(ciphertext)

    def read_ciphertext(self, storage_id):
        if storage_id not in self.blobs:
            raise FileNotFoundError("missing blob")
        return self.blobs[storage_id]

    def delete_ciphertext(self, storage_id):
        self.blobs.pop(storage_id, None)


class FakeStore:
    def __init__(self):
        self.records = {}

    def create_file_record(self, record):
        self.records[record["file_id"]] = dict(record)

    def get_file_record(self, file_id):
        rec = self.records.get(file_id)
        return dict(rec) if rec else None

    def list_file_records(self, *, user_id=None):
        return [dict(r) for r in self.records.values() if user_id is None or r["owner_id"] == user_id]

    def delete_file_record(self, file_id):
        self.records.pop(file_id, None)


class FakeAudit:
    def __init__(self):
        self.events = []

    def record_event(self, actor_id, action, outcome, file_id=None, details=None):
        self.events.append(
            {"actor_id": actor_id, "action": action, "outcome": outcome, "file_id": file_id, "details": details}
        )


def make_service(ctx=None, deny=False, fail_auth=False, bad_validator=False):
    auth = FakeAuth(ctx=ctx, deny=deny, fail=fail_auth)
    storage = FakeStorage()
    store = FakeStore()
    audit = FakeAudit()
    svc = FileService(auth=auth, validator=FakeValidator(fail=bad_validator), storage=storage, store=store, audit=audit)
    return svc, auth, storage, store, audit


def test_upload_download_round_trip(tmp_path: Path):
    svc, auth, storage, store, audit = make_service()
    src = tmp_path / "hello.txt"
    src.write_bytes(b"hello secure world")
    meta = svc.upload_file("token", str(src))

    assert meta["original_name"] == "hello.txt"
    assert meta["owner_id"] == "u1"
    assert "file_id" in meta
    # Ciphertext is stored, not plaintext
    storage_id = store.get_file_record(meta["file_id"])["storage_id"]
    assert storage.blobs[storage_id] != b"hello secure world"

    dest = tmp_path / "out.txt"
    result = svc.download_file("token", meta["file_id"], str(dest))
    assert Path(result).read_bytes() == b"hello secure world"
    assert any(e["action"] == "upload" and e["outcome"] == "success" for e in audit.events)
    assert any(e["action"] == "download" and e["outcome"] == "success" for e in audit.events)


def test_unique_keys_and_nonces_per_upload(tmp_path: Path):
    svc, _, _, store, _ = make_service()
    src = tmp_path / "a.bin"
    src.write_bytes(b"same content")
    m1 = svc.upload_file("token", str(src))
    m2 = svc.upload_file("token", str(src))
    r1 = store.get_file_record(m1["file_id"])
    r2 = store.get_file_record(m2["file_id"])
    assert r1["enc_nonce"] != r2["enc_nonce"]
    assert r1["wrapped_dek"] != r2["wrapped_dek"]
    assert r1["wrap_nonce"] != r2["wrap_nonce"]
    assert r1["storage_id"] != r2["storage_id"]


def test_tampered_ciphertext_blocks_download(tmp_path: Path):
    svc, _, storage, store, audit = make_service()
    src = tmp_path / "secret.txt"
    src.write_bytes(b"sensitive")
    meta = svc.upload_file("token", str(src))
    rec = store.get_file_record(meta["file_id"])
    blob = bytearray(storage.blobs[rec["storage_id"]])
    blob[0] ^= 0x01
    storage.blobs[rec["storage_id"]] = bytes(blob)

    dest = tmp_path / "out.txt"
    with pytest.raises(IntegrityFailure):
        svc.download_file("token", meta["file_id"], str(dest))
    assert not dest.exists()
    assert any(e["action"] == "download" and e["outcome"] == "integrity_failure" for e in audit.events)


def test_tampered_hash_blocks_download(tmp_path: Path):
    svc, _, _, store, audit = make_service()
    src = tmp_path / "secret.txt"
    src.write_bytes(b"sensitive")
    meta = svc.upload_file("token", str(src))
    rec = store.get_file_record(meta["file_id"])
    rec["sha256"] = "0" * 64
    store.records[meta["file_id"]] = rec

    dest = tmp_path / "out.txt"
    with pytest.raises(IntegrityFailure):
        svc.download_file("token", meta["file_id"], str(dest))
    assert not dest.exists()
    assert any(e["outcome"] == "integrity_failure" for e in audit.events)


def test_wrong_kek_blocks_download(tmp_path: Path):
    kek1 = generate_key()
    kek2 = generate_key()
    svc1, _, storage, store, audit = make_service(ctx={"user_id": "u1", "role": "user", "kek": kek1})
    src = tmp_path / "secret.txt"
    src.write_bytes(b"sensitive")
    meta = svc1.upload_file("token", str(src))

    # Same storage/store but different session KEK (wrong user/key context)
    svc2 = FileService(
        auth=FakeAuth(ctx={"user_id": "u1", "role": "user", "kek": kek2}),
        validator=FakeValidator(),
        storage=storage,
        store=store,
        audit=audit,
    )
    dest = tmp_path / "out.txt"
    with pytest.raises(IntegrityFailure):
        svc2.download_file("token", meta["file_id"], str(dest))
    assert not dest.exists()


def test_unauthorized_upload_denied(tmp_path: Path):
    svc, _, _, _, audit = make_service(deny=True)
    src = tmp_path / "x.txt"
    src.write_bytes(b"data")
    with pytest.raises(PermissionDenied):
        svc.upload_file("token", str(src))
    assert any(e["action"] == "upload" and e["outcome"] == "failure" for e in audit.events)


def test_unauthenticated_download_denied(tmp_path: Path):
    svc, _, _, _, _ = make_service(fail_auth=True)
    with pytest.raises(AuthError):
        svc.download_file("token", "file_missing", str(tmp_path / "out.txt"))


def test_delete_removes_record_and_blob(tmp_path: Path):
    svc, _, storage, store, audit = make_service()
    src = tmp_path / "x.txt"
    src.write_bytes(b"data")
    meta = svc.upload_file("token", str(src))
    rec = store.get_file_record(meta["file_id"])
    storage_id = rec["storage_id"]
    assert storage_id in storage.blobs

    svc.delete_file("token", meta["file_id"])
    assert store.get_file_record(meta["file_id"]) is None
    assert storage_id not in storage.blobs
    assert any(e["action"] == "delete" and e["outcome"] == "success" for e in audit.events)


def test_delete_missing_file(tmp_path: Path):
    svc, _, _, _, _ = make_service()
    with pytest.raises(NotFoundError):
        svc.delete_file("token", "nope")


def test_list_files_filters_to_owner():
    svc, _, _, store, _ = make_service(ctx={"user_id": "u1", "role": "user", "kek": generate_key()})
    store.create_file_record({"file_id": "f1", "owner_id": "u1", "original_name": "a.txt", "size": 1, "file_type": "txt"})
    store.create_file_record({"file_id": "f2", "owner_id": "u2", "original_name": "b.txt", "size": 1, "file_type": "txt"})
    files = svc.list_files("token")
    assert [f["file_id"] for f in files] == ["f1"]
    assert "wrapped_dek" not in files[0]


def test_validation_failure_blocks_upload(tmp_path: Path):
    svc, _, _, _, audit = make_service(bad_validator=True)
    src = tmp_path / "bad.txt"
    src.write_bytes(b"data")
    with pytest.raises(ValidationError):
        svc.upload_file("token", str(src))
    assert any(e["action"] == "upload" and e["outcome"] == "failure" for e in audit.events)

def test_swapped_ciphertext_between_files_detected(tmp_path: Path):
    svc, _, storage, store, _ = make_service()
    a = tmp_path / "a.txt"; a.write_bytes(b"alpha")
    b = tmp_path / "b.txt"; b.write_bytes(b"bravo")
    ma = svc.upload_file("token", str(a))
    mb = svc.upload_file("token", str(b))
    ra = store.get_file_record(ma["file_id"])
    rb = store.get_file_record(mb["file_id"])
    # swap ciphertext blobs between records
    storage.blobs[ra["storage_id"]], storage.blobs[rb["storage_id"]] = (
        storage.blobs[rb["storage_id"]],
        storage.blobs[ra["storage_id"]],
    )
    dest = tmp_path / "out.txt"
    with pytest.raises(IntegrityFailure):
        svc.download_file("token", ma["file_id"], str(dest))
    assert not dest.exists()


def test_altered_metadata_detected_via_aad(tmp_path: Path):
    svc, _, _, store, _ = make_service()
    src = tmp_path / "secret.txt"
    src.write_bytes(b"sensitive")
    meta = svc.upload_file("token", str(src))
    rec = store.get_file_record(meta["file_id"])
    # attacker renames metadata to point to different owner/name context
    rec["original_name"] = "renamed.txt"
    store.records[meta["file_id"]] = rec
    dest = tmp_path / "out.txt"
    with pytest.raises(IntegrityFailure):
        svc.download_file("token", meta["file_id"], str(dest))
    assert not dest.exists()
