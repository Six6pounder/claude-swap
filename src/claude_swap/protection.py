"""Opt-in protection for credential backups, including recovery files.

The marker selects a per-store Secret Service key on Linux or user DPAPI
on Windows. Publish it before rewriting any file so an interrupted migration
can resume with the same key. Each record identifies its own backend.
"""

import base64
import ctypes as c
import ctypes.util
import os
import re
import secrets
import subprocess
import sys
from functools import cache
from pathlib import Path

from claude_swap.fsutil import atomic_write_text
from claude_swap.locking import FileLock

_MARKER = ".protection-v1"
_PREFIX = b"cswap1:"
_ERROR = "Cannot access protected backups. Check the user profile and keyring."


def _secret(key_id: str, value: bytes | None = None) -> bytes:
    action = ["lookup"] if value is None else ["store", "--label=Claude Swap backups"]
    try:
        result = subprocess.run(
            ["/usr/bin/secret-tool", *action, "application", "claude-swap", "store", key_id],
            input=value, capture_output=True, timeout=30, check=True,
        )
    except (OSError, subprocess.SubprocessError):
        raise OSError(_ERROR) from None
    return result.stdout.strip()


@cache
def _sodium():
    library = c.util.find_library("sodium")
    if not library:
        raise OSError("Backup protection requires libsodium")
    lib = c.CDLL(library)
    if lib.sodium_init() < 0:
        raise OSError(_ERROR)
    return lib


def _box(data: bytes, key_id: str, decrypt: bool) -> bytes:
    lib = _sodium()
    try:
        key = base64.b64decode(_secret(key_id), validate=True)
    except ValueError:
        raise OSError(_ERROR) from None
    if len(key) != 32:
        raise OSError(_ERROR)
    # libsodium secretbox_easy uses a 24-byte nonce and a 16-byte authenticator.
    if decrypt:
        if len(data) < 40:
            raise OSError(_ERROR)
        nonce, data = data[:24], data[24:]
        operation = lib.crypto_secretbox_open_easy
        size = len(data) - 16
    else:
        nonce = secrets.token_bytes(24)
        operation = lib.crypto_secretbox_easy
        size = len(data) + 16
    output = c.create_string_buffer(size)
    operation.argtypes = [c.c_void_p, c.c_void_p, c.c_ulonglong, c.c_void_p, c.c_void_p]
    if operation(output, data, len(data), nonce, key):
        raise OSError(_ERROR)
    return output.raw if decrypt else nonce + output.raw


def _dpapi(data: bytes, decrypt: bool) -> bytes:
    class Blob(c.Structure):
        _fields_ = [("size", c.c_uint32), ("data", c.c_void_p)]

    source = Blob(len(data), c.cast(c.c_char_p(data), c.c_void_p))
    result = Blob()
    api = c.WinDLL("crypt32")
    operation = api.CryptUnprotectData if decrypt else api.CryptProtectData
    operation.argtypes = [c.POINTER(Blob), c.c_void_p, c.c_void_p, c.c_void_p,
                          c.c_void_p, c.c_uint32, c.POINTER(Blob)]
    # CRYPTPROTECT_UI_FORBIDDEN, user scope.
    if not operation(c.byref(source), None, None, None, None, 1, c.byref(result)):
        raise OSError(_ERROR)
    try:
        return c.string_at(result.data, result.size)
    finally:
        c.windll.kernel32.LocalFree(c.c_void_p(result.data))


def _transform(data: bytes, backend: str, decrypt: bool) -> bytes:
    if backend == "dpapi" and sys.platform == "win32":
        return _dpapi(data, decrypt)
    if sys.platform == "linux" and re.fullmatch(r"[a-f0-9]{32}", backend):
        return _box(data, backend, decrypt)
    raise OSError(_ERROR)


def _read_marker(marker: Path) -> str | None:
    try:
        marker.lstat()
    except FileNotFoundError:
        return None
    if marker.is_symlink() or not marker.is_file():
        raise OSError(_ERROR)
    try:
        return marker.read_text(encoding="ascii").strip()
    except UnicodeError:
        raise OSError(_ERROR) from None


def _backend(directory: Path) -> str | None:
    # Losing either marker must not silently switch future writes to Base64.
    local = _read_marker(directory / _MARKER)
    root = _read_marker(directory.parent / _MARKER)
    if local is not None and root is not None and local != root:
        raise OSError(_ERROR)
    return local if local is not None else root


def encode(directory: Path, credential: str) -> str:
    backend = _backend(directory)
    data = credential.encode()
    if backend is None:
        return base64.b64encode(data).decode()
    sealed = _transform(data, backend, False)
    return f"cswap1:{backend}:" + base64.b64encode(sealed).decode()


def decode(encoded: bytes) -> str:
    if not encoded.startswith(_PREFIX):
        return base64.b64decode(encoded, validate=True).decode()
    try:
        _, backend, payload = encoded.split(b":", 2)
        data = base64.b64decode(payload, validate=True)
        return _transform(data, backend.decode("ascii"), True).decode()
    except (ValueError, OSError):
        raise OSError(_ERROR) from None


def enable(root: Path) -> int:
    """Run offline with other clients stopped. Verify each replacement first."""
    if sys.platform not in ("linux", "win32"):
        raise OSError("Backup protection supports Linux and Windows")
    directory = root / "credentials"
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    if directory.is_symlink() or directory.is_junction():
        raise OSError("Expected a local credentials directory")
    if sys.platform == "linux":
        info = directory.stat()
        if info.st_uid != os.getuid():
            raise OSError("Credentials directory belongs to another user")
        directory.chmod(0o700)
    with FileLock(root / ".lock"):
        backend = _backend(directory)
        if backend is None:
            backend = "dpapi"
            if sys.platform == "linux":
                _sodium()
                backend = secrets.token_hex(16)
                key = base64.b64encode(secrets.token_bytes(32))
                _secret(backend, key)
                if _secret(backend) != key:
                    raise OSError(_ERROR)
        probe = _transform(b"check", backend, False)
        if _transform(probe, backend, True) != b"check":
            raise OSError(_ERROR)
        for marker in (directory / _MARKER, root / _MARKER):
            if _read_marker(marker) is None:
                atomic_write_text(marker, backend, follow_symlinks=False)
        count = 0
        for path in directory.iterdir():
            if not (path.name.startswith((".creds-", ".unclaimed-"))
                    and path.name.endswith((".enc", ".enc.prev"))):
                continue
            if path.is_symlink() or not path.is_file() or path.stat().st_nlink != 1:
                raise OSError("Expected regular credential files")
            raw = path.read_bytes().strip()
            credential = decode(raw)
            if raw.startswith(_PREFIX):
                continue
            replacement = encode(directory, credential)
            if not replacement.startswith("cswap1:") or decode(replacement.encode()) != credential:
                raise OSError(_ERROR)
            atomic_write_text(path, replacement, follow_symlinks=False)
            count += 1
        return count
