import pytest
from argon2 import PasswordHasher

from app.core import security
from app.core.security import hash_password, needs_rehash, verify_password


def test_hash_is_salted_and_verifies():
    first, second = hash_password("secret-pass"), hash_password("secret-pass")
    assert first != second
    assert verify_password(first, "secret-pass")


def test_wrong_password_rejected():
    assert not verify_password(hash_password("secret-pass"), "other")


def test_invalid_hash_rejected():
    assert not verify_password("not-a-hash", "secret-pass")


def test_needs_rehash_false_for_current_params():
    assert not needs_rehash(hash_password("secret-pass"))


def test_needs_rehash_true_for_weaker_params(monkeypatch: pytest.MonkeyPatch):
    weak = hash_password("secret-pass")
    monkeypatch.setattr(security, "_hasher", PasswordHasher(time_cost=2, memory_cost=16))
    assert needs_rehash(weak)
    assert verify_password(weak, "secret-pass")
