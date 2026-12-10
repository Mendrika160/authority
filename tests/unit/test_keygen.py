import os
import stat

from app.core.keys import KeyStore
from scripts.keygen import write_key


def test_write_key_creates_loadable_key(tmp_path):
    path = tmp_path / "nested" / "private.pem"

    assert write_key(path) is True
    assert KeyStore.from_pem(path.read_bytes()).kid


def test_write_key_never_overwrites_existing_key(tmp_path):
    path = tmp_path / "private.pem"
    write_key(path)
    original = path.read_bytes()

    assert write_key(path) is False
    assert path.read_bytes() == original


def test_write_key_is_private(tmp_path):
    path = tmp_path / "private.pem"
    write_key(path)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_write_key_chowns_when_uid_given(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(os, "chown", lambda *args: calls.append(args))
    path = tmp_path / "private.pem"
    write_key(path, 10001)
    assert calls == [(path, 10001, -1)]
