from datetime import UTC, datetime, timedelta

import jwt
import pytest

from logguard.api.security import (
    create_access_token,
    decode_access_token,
    hash_password,
    verify_password,
)
from logguard.config import Settings

SETTINGS = Settings(jwt_secret="rahasia-untuk-test-rahasia-untuk-test")


def test_password_hash_roundtrip():
    hashed = hash_password("kata-sandi-panjang")
    assert hashed != "kata-sandi-panjang"
    assert verify_password("kata-sandi-panjang", hashed)
    assert not verify_password("salah", hashed)


def test_verify_password_with_garbage_hash_is_false():
    assert verify_password("apa-saja", "bukan-hash") is False


def test_token_roundtrip():
    token = create_access_token(7, "admin", SETTINGS)
    payload = decode_access_token(token, SETTINGS)
    assert payload["sub"] == "7"
    assert payload["role"] == "admin"


def test_token_with_other_secret_is_rejected():
    token = create_access_token(1, "viewer", SETTINGS)
    other = Settings(jwt_secret="rahasia-lain-rahasia-lain-rahasia-lain")
    with pytest.raises(jwt.InvalidSignatureError):
        decode_access_token(token, other)


def test_expired_token_is_rejected():
    payload = {"sub": "1", "exp": datetime.now(UTC) - timedelta(minutes=1)}
    token = jwt.encode(payload, SETTINGS.jwt_secret, algorithm="HS256")
    with pytest.raises(jwt.ExpiredSignatureError):
        decode_access_token(token, SETTINGS)


def test_token_without_expiry_is_rejected():
    token = jwt.encode({"sub": "1"}, SETTINGS.jwt_secret, algorithm="HS256")
    with pytest.raises(jwt.MissingRequiredClaimError):
        decode_access_token(token, SETTINGS)
