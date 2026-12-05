from app.core.security import (
    create_access_token,
    decode_access_token,
    hash_password,
    verify_password,
)


def test_password_hash_is_argon2id_and_verifies():
    hashed = hash_password("S3cure-Passw0rd!")
    assert hashed.startswith("$argon2id$")
    assert "S3cure" not in hashed
    assert verify_password("S3cure-Passw0rd!", hashed)
    assert not verify_password("wrong", hashed)


def test_jwt_roundtrip_and_tamper_detection():
    token, expires_in = create_access_token(7, "admin")
    assert expires_in > 0
    payload = decode_access_token(token)
    assert payload["sub"] == "7" and payload["role"] == "admin"
    assert decode_access_token(token + "x") is None
    assert decode_access_token("not.a.token") is None
