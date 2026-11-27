from app.security import hash_password,verify_password

def test_scrypt_password_hash_round_trip():
    hashed=hash_password("StrongPassphrase123!")
    assert hashed.startswith("scrypt$")
    assert verify_password("StrongPassphrase123!",hashed)
    assert not verify_password("WrongPassphrase123!",hashed)

def test_short_password_rejected():
    import pytest
    with pytest.raises(ValueError):
        hash_password("short")
