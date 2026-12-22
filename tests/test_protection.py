"""Backup migration with an isolated Secret Service and the native cipher."""

import base64
import ctypes.util
import sys

import pytest

from claude_swap import protection


@pytest.fixture
def protected_store(temp_home, monkeypatch):
    if sys.platform == "linux":
        if not ctypes.util.find_library("sodium"):
            pytest.skip("libsodium unavailable")
        keys = {}

        def secret(key_id, value=None):
            if value is not None:
                keys[key_id] = value
            return keys[key_id]

        monkeypatch.setattr(protection, "_secret", secret)
    elif sys.platform != "win32":
        pytest.skip("Linux or Windows only")
    (temp_home / "credentials").mkdir()
    return temp_home


def test_migration(protected_store):
    root = protected_store
    directory = root / "credentials"
    names = [".creds-1-a.enc", ".creds-1-a.enc.prev", ".unclaimed-1.enc"]
    for name in names:
        (directory / name).write_bytes(base64.b64encode(name.encode()))
    assert protection.enable(root) == 3
    assert protection.enable(root) == 0
    for name in names:
        data = (directory / name).read_bytes()
        assert data.startswith(b"cswap1:")
        assert protection.decode(data) == name
        with pytest.raises(OSError):
            protection.decode(data[:-12])


def test_retry_after_interruption(protected_store, monkeypatch):
    root = protected_store
    directory = root / "credentials"
    path = directory / ".creds-1-a.enc"
    old = base64.b64encode(b"example")
    path.write_bytes(old)
    publish = protection.atomic_write_text

    def fail(target, *args, **kwargs):
        if target == path:
            raise OSError("disk full")
        publish(target, *args, **kwargs)

    with monkeypatch.context() as m:
        m.setattr(protection, "atomic_write_text", fail)
        with pytest.raises(OSError):
            protection.enable(root)
    assert path.read_bytes() == old
    assert protection.encode(directory, "example").startswith("cswap1:")
    assert protection.enable(root) == 1
    assert protection.decode(path.read_bytes()) == "example"


def test_invalid_backend_never_writes_plaintext(temp_home):
    (temp_home / ".protection-v1").write_text("invalid")
    with pytest.raises(OSError):
        protection.encode(temp_home, "example")


def test_missing_marker_keeps_protection(protected_store):
    root = protected_store
    directory = root / "credentials"
    protection.enable(root)
    (directory / ".protection-v1").unlink()
    assert protection.encode(directory, "sample").startswith("cswap1:")
    assert protection.enable(root) == 0
    assert (directory / ".protection-v1").is_file()


def test_authenticated_proxy_round_trip(protected_store):
    from claude_swap import proxy

    protection.enable(protected_store)
    url = "socks5://example:sample@proxy.test:1080"
    sealed = proxy.stored_proxy(protected_store / "credentials", url)
    assert sealed.startswith("cswap1:")
    assert "sample" not in sealed
    assert proxy.record_proxy({"proxy": sealed}) == url
