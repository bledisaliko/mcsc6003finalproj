from pathlib import Path

import pytest

from integrity import sha256_bytes, sha256_file, verify_sha256_bytes, verify_sha256_file


def test_sha256_bytes_known_vector():
    # NIST-known vector for empty string
    assert sha256_bytes(b"") == ("e3b0c44298fc1c149afbf4c8996fb924"
                                  "27ae41e4649b934ca495991b7852b855")
    assert sha256_bytes(b"abc") == ("ba7816bf8f01cfea414140de5dae2223"
                                     "b00361a396177a9cb410ff61f20015ad")


def test_sha256_file_matches_bytes(tmp_path: Path):
    content = b"file content for hashing" * 100
    p = tmp_path / "sample.bin"
    p.write_bytes(content)
    assert sha256_file(p) == sha256_bytes(content)


def test_sha256_file_chunked(tmp_path: Path):
    content = os_bytes(1024 * 64 + 7)
    p = tmp_path / "big.bin"
    p.write_bytes(content)
    # small chunk size to exercise chunking
    assert sha256_file(p, chunk_size=1024) == sha256_bytes(content)


def os_bytes(n: int) -> bytes:
    # deterministic-ish but varied content
    return bytes((i * 31 + 7) % 256 for i in range(n))


def test_verify_sha256_bytes():
    data = b"important data"
    digest = sha256_bytes(data)
    assert verify_sha256_bytes(data, digest) is True
    assert verify_sha256_bytes(b"tampered", digest) is False


def test_verify_sha256_file(tmp_path: Path):
    p = tmp_path / "data.txt"
    p.write_bytes(b"hello")
    digest = sha256_file(p)
    assert verify_sha256_file(p, digest) is True
    p.write_bytes(b"hello!")
    assert verify_sha256_file(p, digest) is False


def test_verify_rejects_bad_digest_format():
    with pytest.raises(ValueError):
        verify_sha256_bytes(b"data", "not-a-digest")
