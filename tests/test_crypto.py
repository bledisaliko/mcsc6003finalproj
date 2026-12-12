import os

import pytest

from crypto import (
    DecryptionError,
    KeyWrapError,
    build_aad,
    decrypt_bytes,
    encrypt_bytes,
    generate_key,
    generate_nonce,
    unwrap_key,
    wrap_key,
)


def test_generate_key_and_nonce_sizes_and_randomness():
    keys = [generate_key() for _ in range(10)]
    nonces = [generate_nonce() for _ in range(10)]
    assert all(len(k) == 32 for k in keys)
    assert all(len(n) == 12 for n in nonces)
    assert len(set(keys)) == 10
    assert len(set(nonces)) == 10


def test_encrypt_decrypt_round_trip_bytes():
    key = generate_key()
    plaintext = b"secret file contents \x00\x01\x02"
    aad = b"file-metadata"
    blob = encrypt_bytes(plaintext, key, aad=aad)
    assert blob.nonce != b""
    assert blob.ciphertext != plaintext
    out = decrypt_bytes(blob.nonce, blob.ciphertext, key, aad=aad)
    assert out == plaintext


def test_encrypt_uses_fresh_nonce_each_time():
    key = generate_key()
    plaintext = b"same plaintext"
    b1 = encrypt_bytes(plaintext, key, aad=b"aad")
    b2 = encrypt_bytes(plaintext, key, aad=b"aad")
    assert b1.nonce != b2.nonce
    assert b1.ciphertext != b2.ciphertext


def test_decrypt_fails_with_wrong_key():
    key = generate_key()
    other = generate_key()
    blob = encrypt_bytes(b"top secret", key, aad=b"aad")
    with pytest.raises(DecryptionError):
        decrypt_bytes(blob.nonce, blob.ciphertext, other, aad=b"aad")


def test_decrypt_fails_with_tampered_ciphertext():
    key = generate_key()
    blob = encrypt_bytes(b"top secret", key, aad=b"aad")
    tampered = bytearray(blob.ciphertext)
    tampered[0] ^= 0x01
    with pytest.raises(DecryptionError):
        decrypt_bytes(blob.nonce, bytes(tampered), key, aad=b"aad")


def test_decrypt_fails_with_tampered_tag():
    key = generate_key()
    blob = encrypt_bytes(b"top secret", key, aad=b"aad")
    tampered = bytearray(blob.ciphertext)
    tampered[-1] ^= 0x01  # GCM tag is at end
    with pytest.raises(DecryptionError):
        decrypt_bytes(blob.nonce, bytes(tampered), key, aad=b"aad")


def test_decrypt_fails_with_wrong_aad():
    key = generate_key()
    blob = encrypt_bytes(b"top secret", key, aad=b"owner=alice")
    with pytest.raises(DecryptionError):
        decrypt_bytes(blob.nonce, blob.ciphertext, key, aad=b"owner=bob")


def test_decrypt_fails_with_wrong_nonce():
    key = generate_key()
    blob = encrypt_bytes(b"top secret", key, aad=b"aad")
    with pytest.raises(DecryptionError):
        decrypt_bytes(os.urandom(12), blob.ciphertext, key, aad=b"aad")


def test_wrap_unwrap_round_trip():
    dek = generate_key()
    kek = generate_key()
    aad = b"file-id-123"
    wrapped = wrap_key(dek, kek, aad=aad)
    assert wrapped.nonce != b""
    assert wrapped.wrapped_dek != dek
    unwrapped = unwrap_key(wrapped.nonce, wrapped.wrapped_dek, kek, aad=aad)
    assert unwrapped == dek


def test_unwrap_fails_with_wrong_kek():
    dek = generate_key()
    kek = generate_key()
    wrapped = wrap_key(dek, kek, aad=b"aad")
    with pytest.raises(KeyWrapError):
        unwrap_key(wrapped.nonce, wrapped.wrapped_dek, generate_key(), aad=b"aad")


def test_unwrap_fails_with_tampered_wrapped_key():
    dek = generate_key()
    kek = generate_key()
    wrapped = wrap_key(dek, kek, aad=b"aad")
    tampered = bytearray(wrapped.wrapped_dek)
    tampered[0] ^= 0xFF
    with pytest.raises(KeyWrapError):
        unwrap_key(wrapped.nonce, bytes(tampered), kek, aad=b"aad")


def test_build_aad_is_canonical_and_sensitive():
    a = build_aad(file_id="f1", owner_id="u1", original_name="a.txt", storage_id="s1")
    b = build_aad(file_id="f1", owner_id="u1", original_name="a.txt", storage_id="s1")
    c = build_aad(file_id="f2", owner_id="u1", original_name="a.txt", storage_id="s1")
    d = build_aad(file_id="f1", owner_id="u2", original_name="a.txt", storage_id="s1")
    assert a == b
    assert a != c
    assert a != d
