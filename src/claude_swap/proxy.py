"""Per-account egress proxies and a loopback CONNECT router.

Claude receives the loopback URL in ``HTTPS_PROXY``. A detached router keeps
that URL stable while its upstream follows the active account in sequence.json.
Each default router registers before listening. During a switch the marker
blocks CONNECT admission and each router acknowledges the ticket after closing
its tunnels and draining pending handshakes. Isolated sessions keep their own
route and never participate in a default-login switch.
"""

from __future__ import annotations

import argparse
import base64
import contextlib
import contextvars
import functools
import json
import os
import select
import socket
import socketserver
import ssl
import subprocess
import sys
import threading
import time
import urllib.parse
import uuid
from dataclasses import dataclass
from pathlib import Path

from claude_swap import protection
from claude_swap.exceptions import ClaudeSwitchError
from claude_swap.fsutil import atomic_write_text


class ProxyError(ClaudeSwitchError):
    """A proxy setting or local router could not be used."""


_CURRENT_PROXY: contextvars.ContextVar[str | None] = contextvars.ContextVar(
    "claude_swap_account_proxy", default=None
)
_LOCAL_SERVERS: dict[str, ProxyServer] = {}
_LOCAL_SERVERS_LOCK = threading.Lock()
_HEADER_LIMIT = 64 * 1024
_CONNECT_TIMEOUT_S = 15.0
_ROUTE_POLL_S = 0.25


def normalize_proxy_url(value: object) -> str:
    """Validate and normalize an HTTP, HTTPS or SOCKS5 upstream URL.

    Error messages deliberately exclude the input, which may carry a password.
    """
    if not isinstance(value, str) or not value.strip():
        raise ValueError("proxy must be an http://, https://, socks5://, or socks5h:// URL")
    value = value.strip()
    if any(char.isspace() for char in value):
        raise ValueError("proxy URL must not contain whitespace")
    try:
        parsed = urllib.parse.urlsplit(value)
        scheme = parsed.scheme.lower()
        if scheme not in ("http", "https", "socks5", "socks5h"):
            raise ValueError("proxy scheme must be http, https, socks5, or socks5h")
        if parsed.hostname is None:
            raise ValueError("proxy URL must include a host")
        port = parsed.port
        if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
            raise ValueError("proxy URL must not include a path, query, or fragment")
        if port is not None and not 1 <= port <= 65535:
            raise ValueError("proxy port must be between 1 and 65535")
        if scheme in ("socks5", "socks5h"):
            for credential in (parsed.username, parsed.password):
                if credential is not None and len(
                    urllib.parse.unquote(credential).encode("utf-8")
                ) > 255:
                    raise ValueError("SOCKS5 credentials must be at most 255 bytes")
    except ValueError as e:
        if str(e).startswith(("proxy", "SOCKS5")):
            raise
        raise ValueError("proxy URL has an invalid host or port") from None
    return urllib.parse.urlunsplit((scheme, parsed.netloc, "", "", ""))


def stored_proxy(directory: Path, url: str) -> str:
    """Only store authenticated routes when native protection is active."""
    if urllib.parse.urlsplit(url).username is None:
        return url
    try:
        sealed = protection.encode(directory, url)
        if not sealed.startswith("cswap1:"):
            raise ProxyError("Run cswap protect before storing proxy credentials")
        if protection.decode(sealed.encode()) == url:
            return sealed
    except (OSError, ValueError):
        pass
    raise ProxyError("Could not protect proxy credentials")


@functools.lru_cache(maxsize=32)
def _decrypt_route(value: str) -> str:
    return protection.decode(value.encode())


def record_proxy(record: dict) -> str | None:
    if "proxy" not in record:
        return None
    raw = record["proxy"]
    try:
        if isinstance(raw, str) and raw.startswith("cswap1:"):
            raw = _decrypt_route(raw)
        return normalize_proxy_url(raw)
    except (ValueError, OSError):
        raise ProxyError("Invalid or unavailable account proxy") from None


def display_proxy_url(proxy_url: str) -> str:
    """Return a proxy URL safe to print, with any password replaced."""
    parsed = urllib.parse.urlsplit(proxy_url)
    if parsed.password is None:
        return proxy_url
    host = parsed.hostname or ""
    if ":" in host:
        host = f"[{host}]"
    if parsed.port is not None:
        host = f"{host}:{parsed.port}"
    userinfo = urllib.parse.quote(parsed.username or "", safe="")
    return urllib.parse.urlunsplit(
        (parsed.scheme, f"{userinfo}:***@{host}", "", "", "")
    )


@contextlib.contextmanager
def route_requests(proxy_url: str | None):
    """Route oauth.py's urllib requests through one account's upstream."""
    token = _CURRENT_PROXY.set(proxy_url)
    try:
        yield
    finally:
        _CURRENT_PROXY.reset(token)


def current_request_proxy() -> str | None:
    return _CURRENT_PROXY.get()


def account_request_proxy(func):
    """Bind a switcher method's account number to its configured upstream."""

    @functools.wraps(func)
    def routed(self, account_num, *args, **kwargs):
        with route_requests(self.account_route(str(account_num))):
            return func(self, account_num, *args, **kwargs)

    return routed


def local_proxy_url(proxy_url: str) -> str:
    """A process-lifetime loopback router for urllib and sign-in children."""
    normalized = normalize_proxy_url(proxy_url)
    with _LOCAL_SERVERS_LOCK:
        server = _LOCAL_SERVERS.get(normalized)
        if server is None:
            server = ProxyServer(proxy_url=normalized)
            server.start()
            _LOCAL_SERVERS[normalized] = server
        return server.url


def proxy_environment(env: dict[str, str], local_url: str) -> dict[str, str]:
    """Select the loopback router without letting a broader proxy override it."""
    for name in list(env):
        if name.lower() in ("all_proxy", "https_proxy", "http_proxy"):
            del env[name]
        elif name.lower() == "no_proxy":
            env[name] = ",".join(
                entry.strip() for entry in env[name].split(",")
                if entry.strip().lower() in ("localhost", "127.0.0.1", "::1", "[::1]")
            )
    if local_url:
        env["HTTPS_PROXY"] = env["https_proxy"] = local_url
    return env


@dataclass(frozen=True)
class _Route:
    account: str
    proxy_url: str | None


class _RouteSource:
    def __init__(
        self,
        sequence_file: Path | None = None,
        account: str | None = None,
        proxy_url: str | None = None,
    ):
        self.sequence_file = sequence_file
        self.account = account
        self.proxy_url = proxy_url

    @property
    def follows_file(self) -> bool:
        return self.sequence_file is not None

    def read(self) -> _Route:
        if self.sequence_file is None:
            return _Route("fixed", self.proxy_url)
        data = json.loads(self.sequence_file.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or not isinstance(data.get("accounts"), dict):
            raise ProxyError("Invalid account list")
        account = self.account or str(data.get("activeAccountNumber"))
        record = data["accounts"].get(account)
        if not isinstance(record, dict):
            raise ProxyError("Cannot determine the account route")
        return _Route(account, record_proxy(record))


_BLOCK = ".proxy-blocked"
_ROUTER = ".proxy-router-"
_DRAIN_TIMEOUT_S = 20.0


def _ticket(root: Path) -> str | None:
    try:
        return (root / _BLOCK).read_text(encoding="ascii")
    except FileNotFoundError:
        return None


def traffic_blocked(root: Path) -> bool:
    try:
        return _ticket(root) is not None
    except (OSError, ValueError):
        raise ProxyError("Cannot verify proxy switch state") from None


def _router_exited(pid: int) -> bool:
    """Check for exit even when Windows still holds a handle to the process."""
    if sys.platform == "win32":
        import _winapi

        try:
            handle = _winapi.OpenProcess(0x00100000, False, pid)  # SYNCHRONIZE
        except OSError as exc:
            return exc.winerror == 87  # ERROR_INVALID_PARAMETER
        try:
            return _winapi.WaitForSingleObject(handle, 0) == _winapi.WAIT_OBJECT_0
        finally:
            _winapi.CloseHandle(handle)

    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return True
    except PermissionError:
        pass
    return False


def _wait_for_routers(root: Path, ticket: str) -> None:
    """A new router checks the marker before serving its first CONNECT."""
    deadline = time.monotonic() + _DRAIN_TIMEOUT_S
    waiting = [p for p in root.iterdir() if p.name.startswith(_ROUTER)
               and p.name.endswith(".ack")]
    while waiting:
        if _ticket(root) != ticket:
            raise ProxyError("Another account switch superseded this one")
        for path in waiting.copy():
            try:
                if path.read_text(encoding="ascii") == ticket:
                    waiting.remove(path)
                    continue
                pid = int(path.name.removeprefix(_ROUTER).split("-", 1)[0])
                if pid > 1 and _router_exited(pid):
                    path.unlink()
                    waiting.remove(path)
            except FileNotFoundError:
                waiting.remove(path)
        if waiting:
            if time.monotonic() >= deadline:
                raise ProxyError("Router did not confirm shutdown. Traffic remains blocked.")
            time.sleep(0.025)


def _probe_route(url: str | None) -> None:
    """Verify proxy authentication and CONNECT without sending an OAuth request."""
    if url is None:
        return
    try:
        with _open_upstream(url, "api.anthropic.com", 443):
            pass
    except (OSError, ValueError, ProxyError):
        raise ProxyError(
            "Target proxy check failed. Default traffic remains blocked. "
            "Retry the switch or run cswap proxy --resume for the current account."
        ) from None


class SwitchBarrier:
    """Drain default routers before mutation. A failed operation leaves the marker.

    Each attempt has its own ticket. The target and ticket are checked again
    under cswap's lock after the network probe, so another process cannot
    release the block with a stale probe result.
    """

    def __init__(self, root: Path, target: str, data: dict):
        self.root = root
        self.target = target
        self.ticket = None
        self.record = data.get("accounts", {}).get(target, {})
        if self._needed(data):
            self.ticket = uuid.uuid4().hex

    def _needed(self, data: dict) -> bool:
        return traffic_blocked(self.root) or any(
            isinstance(record, dict) and "proxy" in record
            for record in data.get("accounts", {}).values()
        )

    def prepare(self, lock_file: Path) -> None:
        from claude_swap.locking import FileLock

        if self.ticket is None:
            return
        try:
            with FileLock(lock_file):
                atomic_write_text(self.root / _BLOCK, self.ticket, follow_symlinks=False)
            _wait_for_routers(self.root, self.ticket)
            _probe_route(record_proxy(self.record))
        except (OSError, ValueError):
            raise ProxyError("Cannot coordinate proxy routers. Check the backup directory.") from None

    @contextlib.contextmanager
    def commit(self, data: dict):
        """Enter under cswap's lock and release only after successful mutation."""
        if self.ticket is None:
            if self._needed(data):
                raise ProxyError("Proxy settings changed. Retry the switch.")
        elif (_ticket(self.root) != self.ticket
              or data.get("accounts", {}).get(self.target) != self.record):
            raise ProxyError("Account or proxy changed during verification. Retry the switch.")
        yield data
        if self.ticket is not None:
            if str(data.get("activeAccountNumber")) != self.target:
                raise ProxyError("Unconfirmed active account. Traffic remains blocked.")
            try:
                (self.root / _BLOCK).unlink()
            except OSError:
                raise ProxyError("Traffic remains blocked. Run cswap proxy --resume.") from None


class ProxyServer:
    """A loopback-only HTTP CONNECT server with a replaceable upstream."""

    def __init__(
        self,
        sequence_file: Path | None = None,
        account: str | None = None,
        proxy_url: str | None = None,
        parent_pid: int | None = None,
    ):
        self.source = _RouteSource(sequence_file, account, proxy_url)
        self.parent_pid = parent_pid
        self._route = self.source.read()
        if sequence_file is not None and account is not None:
            # An isolated profile belongs to the account it launched with.
            # Later slot moves or proxy edits apply to its next launch, not to
            # live connections that still hold that account's credential.
            self.source = _RouteSource(proxy_url=self._route.proxy_url)
        self._registration = None
        if self.source.follows_file:
            self._registration = sequence_file.parent / (
                f"{_ROUTER}{os.getpid()}-{uuid.uuid4().hex}.ack"
            )
        self._acknowledged = None
        self._opening: set[socket.socket] = set()
        self._route_lock = threading.Lock()
        self._refresh_lock = threading.Lock()
        self._connections: set[tuple[socket.socket, socket.socket]] = set()
        self._connections_lock = threading.Lock()
        self._server = _ConnectServer(("127.0.0.1", 0), _ConnectHandler, self)
        self._serve_thread: threading.Thread | None = None
        self._monitor_thread: threading.Thread | None = None
        self._stopped = threading.Event()

    @property
    def url(self) -> str:
        host, port = self._server.server_address[:2]
        return f"http://{host}:{port}"

    def start(self) -> None:
        if self._registration:
            atomic_write_text(self._registration, "", follow_symlinks=False)
        self._serve_thread = threading.Thread(
            target=self._server.serve_forever,
            kwargs={"poll_interval": 0.1},
            name="cswap-proxy-listen",
            daemon=True,
        )
        self._serve_thread.start()
        if self.source.follows_file or self.parent_pid is not None:
            self._monitor_thread = threading.Thread(
                target=self._monitor,
                name="cswap-proxy-route",
                daemon=True,
            )
            self._monitor_thread.start()

    def route(self) -> _Route:
        with self._route_lock:
            return self._route

    @contextlib.contextmanager
    def opening(self, client: socket.socket):
        # Count from admission through registration. A connection in the
        # upstream handshake must finish or fail before we acknowledge.
        with self._connections_lock:
            blocked = self._stopped.is_set() or (
                self._registration and _ticket(self._registration.parent) is not None
            )
            if not blocked:
                self._opening.add(client)
        try:
            # Keep a rejection final even if the switch finishes or the
            # route becomes valid while the handler reads the headers.
            route = None
            if not blocked:
                with contextlib.suppress(ProxyError):
                    route = self.refresh_route()
            yield route
        finally:
            with self._connections_lock:
                self._opening.discard(client)

    def register(
        self, route: _Route, client: socket.socket, upstream: socket.socket
    ) -> bool:
        pair = (client, upstream)
        with self._connections_lock:
            if (self._stopped.is_set() or route != self.route()
                    or (self._registration and _ticket(self._registration.parent) is not None)):
                _close_socket(client)
                _close_socket(upstream)
                return False
            self._connections.add(pair)
            return True

    def unregister(self, pair: tuple[socket.socket, socket.socket]) -> None:
        with self._connections_lock:
            self._connections.discard(pair)

    def _drop_connections(self) -> None:
        with self._connections_lock:
            pairs = list(self._connections)
            self._connections.clear()
        for client, upstream in pairs:
            _close_socket(client)
            _close_socket(upstream)

    def refresh_route(self) -> _Route:
        """Check the latest slot on CONNECT as well as while tunnels are idle."""
        if not self.source.follows_file:
            return self.route()
        with self._refresh_lock:
            try:
                if self._registration:
                    ticket = _ticket(self._registration.parent)
                    if ticket is not None:
                        self._drop_connections()
                        with self._connections_lock:
                            for client in self._opening:
                                _close_socket(client)
                            if not self._opening and self._acknowledged != ticket:
                                atomic_write_text(self._registration, ticket, follow_symlinks=False)
                                self._acknowledged = ticket
                        raise ProxyError("Switch in progress")
                route = self.source.read()
            except (OSError, ValueError, TypeError, ProxyError):
                self._drop_connections()
                raise ProxyError("Account route unavailable") from None
            if route != self.route():
                with self._route_lock:
                    self._route = route
                self._drop_connections()
            return route

    def _monitor(self) -> None:
        while not self._stopped.wait(_ROUTE_POLL_S):
            if self.parent_pid is not None and _router_exited(self.parent_pid):
                self.stop()
                return
            with contextlib.suppress(ProxyError):
                self.refresh_route()

    def stop(self) -> None:
        if self._stopped.is_set():
            return
        self._stopped.set()
        self._drop_connections()
        self._server.shutdown()
        self._server.server_close()
        if self._serve_thread is not None and self._serve_thread is not threading.current_thread():
            self._serve_thread.join(timeout=2)
        if self._registration:
            self._registration.unlink(missing_ok=True)


class _ConnectServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True
    block_on_close = False

    def __init__(self, address, handler, owner: ProxyServer):
        self.owner = owner
        super().__init__(address, handler)


class _ConnectHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        client: socket.socket = self.request
        upstream: socket.socket | None = None
        pair: tuple[socket.socket, socket.socket] | None = None
        established = False
        try:
            client.settimeout(_CONNECT_TIMEOUT_S)
            with self.server.owner.opening(client) as route:
                # Closing with unread CONNECT data can reset the socket on
                # Windows before the client receives the 502 response.
                request = _read_headers(client)
                if route is None:
                    raise ProxyError("Account route unavailable")
                host, port = _connect_target(request)
                if self.server.owner.refresh_route() != route:
                    raise ProxyError("Route changed during CONNECT")
                upstream = _open_upstream(route.proxy_url, host, port)
                pair = (client, upstream)
                if not self.server.owner.register(route, client, upstream):
                    raise ProxyError("account route changed while connecting")
            client.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            established = True
            client.settimeout(None)
            upstream.settimeout(None)
            _tunnel(client, upstream)
        except (OSError, ValueError, ProxyError):
            if not established:
                with contextlib.suppress(OSError):
                    client.sendall(
                        b"HTTP/1.1 502 Bad Gateway\r\n"
                        b"Connection: close\r\nContent-Length: 0\r\n\r\n"
                    )
        finally:
            if pair is not None:
                self.server.owner.unregister(pair)
            _close_socket(client)
            if upstream is not None:
                _close_socket(upstream)


def _read_headers(sock: socket.socket) -> bytes:
    data = bytearray()
    while b"\r\n\r\n" not in data:
        chunk = sock.recv(4096)
        if not chunk:
            raise ValueError("connection closed during headers")
        data.extend(chunk)
        if len(data) > _HEADER_LIMIT:
            raise ValueError("headers too large")
    return bytes(data)


def _connect_target(request: bytes) -> tuple[str, int]:
    first_line = request.split(b"\r\n", 1)[0].decode("ascii")
    parts = first_line.split()
    if len(parts) != 3 or parts[0].upper() != "CONNECT":
        raise ValueError("only CONNECT is supported")
    parsed = urllib.parse.urlsplit(f"//{parts[1]}")
    if parsed.hostname is None or parsed.port is None:
        raise ValueError("CONNECT requires host:port")
    return parsed.hostname, parsed.port


def _open_upstream(proxy_url: str | None, host: str, port: int) -> socket.socket:
    if proxy_url is None:
        return socket.create_connection((host, port), timeout=_CONNECT_TIMEOUT_S)
    parsed = urllib.parse.urlsplit(proxy_url)
    proxy_port = parsed.port or {"http": 80, "https": 443}.get(parsed.scheme, 1080)
    upstream = socket.create_connection(
        (parsed.hostname, proxy_port), timeout=_CONNECT_TIMEOUT_S
    )
    try:
        if parsed.scheme == "https":
            upstream = ssl.create_default_context().wrap_socket(
                upstream, server_hostname=parsed.hostname
            )
        if parsed.scheme in ("http", "https"):
            _http_connect(upstream, parsed, host, port)
        else:
            _socks5_connect(upstream, parsed, host, port)
        return upstream
    except Exception:
        _close_socket(upstream)
        raise


def _http_connect(
    upstream: socket.socket,
    parsed: urllib.parse.SplitResult,
    host: str,
    port: int,
) -> None:
    authority = _authority(host, port)
    headers = [f"CONNECT {authority} HTTP/1.1", f"Host: {authority}"]
    if parsed.username is not None:
        username = urllib.parse.unquote(parsed.username)
        password = urllib.parse.unquote(parsed.password or "")
        credentials = base64.b64encode(
            f"{username}:{password}".encode("utf-8")
        ).decode("ascii")
        headers.append(f"Proxy-Authorization: Basic {credentials}")
    upstream.sendall(("\r\n".join(headers) + "\r\n\r\n").encode("ascii"))
    response = _read_headers(upstream)
    try:
        status = int(response.split(b"\r\n", 1)[0].split()[1])
    except (IndexError, ValueError):
        raise ProxyError("upstream proxy returned an invalid CONNECT response") from None
    if status != 200:
        raise ProxyError("upstream proxy refused the CONNECT request")


def _socks5_connect(
    upstream: socket.socket,
    parsed: urllib.parse.SplitResult,
    host: str,
    port: int,
) -> None:
    authenticated = parsed.username is not None
    methods = b"\x00\x02" if authenticated else b"\x00"
    upstream.sendall(b"\x05" + bytes([len(methods)]) + methods)
    response = _recv_exact(upstream, 2)
    if response[0] != 5 or response[1] == 255:
        raise ProxyError("SOCKS5 proxy refused authentication methods")
    if response[1] == 2:
        if not authenticated:
            raise ProxyError("SOCKS5 proxy requires authentication")
        username = urllib.parse.unquote(parsed.username or "").encode("utf-8")
        password = urllib.parse.unquote(parsed.password or "").encode("utf-8")
        upstream.sendall(
            b"\x01"
            + bytes([len(username)])
            + username
            + bytes([len(password)])
            + password
        )
        if _recv_exact(upstream, 2)[1] != 0:
            raise ProxyError("SOCKS5 proxy rejected its credentials")
    elif response[1] != 0:
        raise ProxyError("SOCKS5 proxy selected an unsupported authentication method")

    host_bytes = host.encode("idna")
    if len(host_bytes) > 255:
        raise ProxyError("destination hostname is too long")
    upstream.sendall(
        b"\x05\x01\x00\x03"
        + bytes([len(host_bytes)])
        + host_bytes
        + port.to_bytes(2, "big")
    )
    reply = _recv_exact(upstream, 4)
    if reply[0] != 5 or reply[1] != 0:
        raise ProxyError("SOCKS5 proxy refused the connection")
    if reply[3] == 1:
        _recv_exact(upstream, 4)
    elif reply[3] == 3:
        _recv_exact(upstream, _recv_exact(upstream, 1)[0])
    elif reply[3] == 4:
        _recv_exact(upstream, 16)
    else:
        raise ProxyError("SOCKS5 proxy returned an invalid address")
    _recv_exact(upstream, 2)


def _recv_exact(sock: socket.socket, count: int) -> bytes:
    data = bytearray()
    while len(data) < count:
        chunk = sock.recv(count - len(data))
        if not chunk:
            raise ProxyError("upstream proxy closed the connection")
        data.extend(chunk)
    return bytes(data)


def _authority(host: str, port: int) -> str:
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


def _tunnel(client: socket.socket, upstream: socket.socket) -> None:
    sockets = [client, upstream]
    while True:
        if isinstance(upstream, ssl.SSLSocket) and upstream.pending():
            readable = [upstream]
        else:
            readable, _, _ = select.select(sockets, [], [], 1.0)
        for source in readable:
            if isinstance(source, ssl.SSLSocket):
                # TLS control records can make select readable without any
                # application bytes. Keep the client-to-proxy path moving.
                source.setblocking(False)
                try:
                    data = source.recv(64 * 1024)
                except (ssl.SSLWantReadError, ssl.SSLWantWriteError):
                    continue
                finally:
                    source.setblocking(True)
            else:
                data = source.recv(64 * 1024)
            if not data:
                return
            (upstream if source is client else client).sendall(data)


def _close_socket(sock: socket.socket) -> None:
    with contextlib.suppress(OSError):
        sock.shutdown(socket.SHUT_RDWR)
    with contextlib.suppress(OSError):
        sock.close()


def start_detached_proxy(
    sequence_file: Path,
    account: str | None,
    parent_pid: int,
) -> str:
    """Start a router that follows one slot, or the active slot when omitted."""
    sequence_file.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    ready = sequence_file.parent / f".proxy-ready-{uuid.uuid4().hex}.json"
    command = [
        sys.executable,
        "-P",
        "-m",
        "claude_swap.proxy",
        "--serve",
        "--sequence",
        str(sequence_file),
        "--ready",
        str(ready),
        "--parent-pid",
        str(parent_pid),
    ]
    if account is not None:
        command += ["--account", str(account)]
    options = {
        "stdin": subprocess.DEVNULL,
        "stdout": subprocess.DEVNULL,
        "stderr": subprocess.DEVNULL,
    }
    if sys.platform == "win32":
        options["creationflags"] = 0x00000008 | 0x00000200
    else:
        options["start_new_session"] = True
    try:
        process = subprocess.Popen(command, **options)
    except OSError as e:
        raise ProxyError(f"could not start the local account proxy: {e}") from e
    deadline = time.monotonic() + 10
    try:
        while time.monotonic() < deadline:
            if ready.exists():
                try:
                    result = json.loads(ready.read_text(encoding="utf-8"))
                except (OSError, json.JSONDecodeError):
                    result = None
                if isinstance(result, dict) and result.get("url"):
                    return str(result["url"])
                if isinstance(result, dict) and result.get("error"):
                    raise ProxyError("could not start the local account proxy")
            if process.poll() is not None:
                raise ProxyError("the local account proxy exited during startup")
            time.sleep(0.025)
        process.terminate()
        raise ProxyError("timed out starting the local account proxy")
    finally:
        ready.unlink(missing_ok=True)


def _serve(arguments: argparse.Namespace) -> None:
    ready = Path(arguments.ready)
    server: ProxyServer | None = None
    try:
        server = ProxyServer(
            sequence_file=Path(arguments.sequence),
            account=arguments.account,
            parent_pid=arguments.parent_pid,
        )
        server.start()
        atomic_write_text(ready, json.dumps({"url": server.url}))
        while not server._stopped.wait(0.5):
            pass
    except Exception:
        if server is not None:
            server.stop()
        with contextlib.suppress(OSError):
            atomic_write_text(ready, json.dumps({"error": "startup failed"}))


def main() -> None:
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--serve", action="store_true")
    parser.add_argument("--sequence", required=True)
    parser.add_argument("--account")
    parser.add_argument("--ready", required=True)
    parser.add_argument("--parent-pid", type=int, required=True)
    arguments = parser.parse_args()
    if arguments.serve:
        _serve(arguments)


if __name__ == "__main__":
    main()
