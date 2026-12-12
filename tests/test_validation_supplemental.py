"""Supplemental unit tests for validation.py (written in the final phase).

Bilgehan's original tests/test_validation.py is missing from the combined
project. These tests check the documented allow-list rules directly, including
boundary values, independently of the upload pipeline.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

import validation as v
from file_service import ValidationError


# --------------------------------------------------------------------- usernames
@pytest.mark.parametrize(
    "name,expected",
    [
        ("alice", "alice"),
        ("Alice", "alice"),
        ("  bob.smith ", "bob.smith"),
        ("a_b-c.d", "a_b-c.d"),
        ("abc", "abc"),
        ("a" * 32, "a" * 32),
    ],
)
def test_valid_usernames(name, expected):
    assert v.validate_username(name) == expected


@pytest.mark.parametrize(
    "name",
    [
        "ab",
        "a" * 33,
        "1abc",
        "_abc",
        "ab cd",
        "ab/cd",
        "ab\\cd",
        "ab\x00cd",
        "аlice",  # Cyrillic а
        "alice'--",
        "x' OR '1'='1",
        "",
        "   ",
    ],
)
def test_invalid_usernames(name):
    with pytest.raises(ValidationError):
        v.validate_username(name)


def test_reserved_usernames_only_with_allow_flag():
    with pytest.raises(ValidationError):
        v.validate_username("admin")
    assert v.validate_username("admin", allow_reserved=True) == "admin"


def test_non_string_username_rejected():
    with pytest.raises(ValidationError):
        v.normalize_username(None)  # type: ignore[arg-type]


# --------------------------------------------------------------------- passwords
def test_password_length_boundaries():
    base = "Aa1!"
    assert v.password_problems(base + "x" * (v.PASSWORD_MIN_LEN - 4)) == []
    assert v.password_problems(base + "x" * (v.PASSWORD_MIN_LEN - 5))  # one short
    assert v.password_problems(base + "x" * (v.PASSWORD_MAX_LEN - 4)) == []
    assert v.password_problems(base + "x" * (v.PASSWORD_MAX_LEN - 3))  # one long


@pytest.mark.parametrize(
    "password,fragment",
    [
        ("onlylowercaseletters", "at least 3"),
        ("Password1234", "too common"),
        ("Has\nNewline-123", "control"),
        ("Bob-Secret-1234", "username"),
    ],
)
def test_password_policy_messages(password, fragment):
    problems = v.password_problems(password, "bob")
    assert any(fragment in p for p in problems)


def test_validate_password_reports_all_problems_together():
    with pytest.raises(ValidationError) as exc:
        v.validate_password("abc")
    assert "at least" in str(exc.value) and ";" in str(exc.value)


# --------------------------------------------------------------------- filenames
@pytest.mark.parametrize("name", ["report.pdf", "My File (1).docx", "a.txt", "data_2026-12.csv"])
def test_valid_filenames(name):
    assert v.validate_filename(name) == name


@pytest.mark.parametrize(
    "name",
    [
        "",
        ".hidden.txt",
        "../secret.txt",
        "..\\secret.txt",
        "dir/file.txt",
        "dir\\file.txt",
        "a\x00b.txt",
        "CON.txt",
        "con",
        "lpt1.pdf",
        "COM9.csv",
        "nul.md",
        "name.",
        "name ",
        "x" * 256,
        "bad;rm -rf.txt",
        "file<1>.txt",
        "pipe|name.txt",
        "a..b.txt",
        "‮txt.exe",
    ],
)
def test_invalid_filenames(name):
    with pytest.raises(ValidationError):
        v.validate_filename(name)


def test_error_messages_do_not_echo_input():
    evil = "<script>alert(1)</script>.txt"
    with pytest.raises(ValidationError) as exc:
        v.validate_filename(evil)
    assert "script" not in str(exc.value)


# ------------------------------------------------------------------ types / sizes
@pytest.mark.parametrize("ext", sorted(v.ALLOWED_FILE_TYPES))
def test_allowed_types(ext):
    assert v.validate_file_type(ext.upper()) == ext


@pytest.mark.parametrize("ext", ["exe", "bat", "ps1", "js", "dll", "html", "zip", "", ".exe"])
def test_disallowed_types(ext):
    with pytest.raises(ValidationError):
        v.validate_file_type(ext)


@pytest.mark.parametrize(
    "size,ok",
    [
        (0, False),
        (-1, False),
        (1, True),
        (v.MAX_FILE_SIZE, True),
        (v.MAX_FILE_SIZE + 1, False),
    ],
)
def test_size_boundaries(size, ok):
    if ok:
        assert v.validate_file_size(size) == size
    else:
        with pytest.raises(ValidationError):
            v.validate_file_size(size)


@pytest.mark.parametrize("size", [True, 10.5, "10", None])
def test_size_must_be_an_integer(size):
    with pytest.raises(ValidationError):
        v.validate_file_size(size)  # type: ignore[arg-type]


def test_declared_type_must_match_extension():
    v.validate_file("report.pdf", 100, "pdf")
    for name, declared in [
        ("report.pdf.exe", "pdf"),
        ("report.pdf", "txt"),
        ("noextension", "txt"),
    ]:
        with pytest.raises(ValidationError):
            v.validate_file(name, 100, declared)


def test_validator_adapter_uses_same_rules():
    v.Validator().validate_file("notes.md", 10, "md")
    with pytest.raises(ValidationError):
        v.Validator().validate_file("notes.exe", 10, "exe")


# ------------------------------------------------------- storage ids / vault paths
@pytest.mark.parametrize("sid", ["blob_" + "0" * 32, "blob_" + "af" * 16, "file_" + "1" * 32])
def test_valid_storage_ids(sid):
    assert v.validate_storage_id(sid) == sid


@pytest.mark.parametrize(
    "sid",
    [
        "../../etc/passwd",
        "blob_" + "0" * 31,
        "blob_" + "0" * 33,
        "blob_" + "G" * 32,
        "BLOB_" + "0" * 32,
        "blob_../" + "0" * 26,
        "",
        "/abs/blob_" + "0" * 32,
        None,
    ],
)
def test_invalid_storage_ids(sid):
    with pytest.raises(ValidationError):
        v.validate_storage_id(sid)  # type: ignore[arg-type]


def test_safe_vault_path_stays_inside_vault(tmp_path):
    sid = "blob_" + "a" * 32
    path = v.safe_vault_path(tmp_path, sid)
    assert path.parent == tmp_path.resolve() and path.name == sid
    with pytest.raises(ValidationError):
        v.safe_vault_path(tmp_path, "../" + sid)


def test_safe_vault_path_rejects_symlink_escape(tmp_path):
    vault = tmp_path / "vault"
    outside = tmp_path / "outside"
    vault.mkdir()
    outside.mkdir()
    sid = "blob_" + "b" * 32
    try:
        os.symlink(outside / "target", vault / sid)
    except (OSError, NotImplementedError):
        pytest.skip("creating symlinks is not permitted on this system")
    with pytest.raises(ValidationError):
        v.safe_vault_path(vault, sid)
    assert not Path(outside / "target").exists()
