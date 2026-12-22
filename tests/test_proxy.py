"""Per-account proxy validation, storage, launch wiring and CONNECT routing."""

from __future__ import annotations

import base64
import json
import socket
import subprocess
import sys
import threading
import time
import urllib.request
from pathlib import Path
from ssl import SSLContext

import pytest

from claude_swap import oauth
from claude_swap import proxy
from claude_swap import signin
from claude_swap.cli import _proxy_command
from claude_swap.fsutil import atomic_write_text
from claude_swap.session import SessionManager
from claude_swap.switcher import ClaudeAccountSwitcher

from tests.test_account_policy_store import PolicyStoreBase


class _TcpServer:
    def __init__(self):
        self.listener = socket.socket()
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen()
        self.port = self.listener.getsockname()[1]
        self.thread = threading.Thread(target=self._accept, daemon=True)
        self.thread.start()

    def _accept(self):
        while True:
            try:
                client, _ = self.listener.accept()
            except OSError:
                return
            threading.Thread(target=self.handle, args=(client,), daemon=True).start()

    def close(self):
        self.listener.close()


class _Target(_TcpServer):
    def __init__(self, name: str):
        self.name = name
        super().__init__()

    def handle(self, client: socket.socket):
        try:
            client.settimeout(3)
            request = client.recv(4096)
            if request:
                body = self.name.encode()
                client.sendall(
                    b"HTTP/1.1 200 OK\r\nContent-Length: "
                    + str(len(body)).encode()
                    + b"\r\nConnection: close\r\n\r\n"
                    + body
                )
        finally:
            client.close()


class _HttpUpstream(_TcpServer):
    def __init__(self, target: _Target):
        self.target = target
        self.targets = []
        self.authorizations = []
        super().__init__()

    def handle(self, client: socket.socket):
        upstream = None
        try:
            client.settimeout(3)
            request = proxy._read_headers(client)
            lines = request.decode("ascii").split("\r\n")
            self.targets.append(lines[0].split()[1])
            for line in lines:
                if line.lower().startswith("proxy-authorization:"):
                    self.authorizations.append(line.split(" ", 1)[1])
            upstream = socket.create_connection(("127.0.0.1", self.target.port), timeout=3)
            client.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            client.settimeout(None)
            upstream.settimeout(None)
            proxy._tunnel(client, upstream)
        except OSError:
            pass
        finally:
            client.close()
            if upstream is not None:
                upstream.close()


class _SocksUpstream(_TcpServer):
    def __init__(self, target: _Target):
        self.target = target
        self.usernames = []
        self.destinations = []
        super().__init__()

    def handle(self, client: socket.socket):
        upstream = None
        try:
            client.settimeout(3)
            greeting = proxy._recv_exact(client, 2)
            methods = proxy._recv_exact(client, greeting[1])
            if 2 in methods:
                client.sendall(b"\x05\x02")
                version = proxy._recv_exact(client, 2)
                username = proxy._recv_exact(client, version[1])
                password_length = proxy._recv_exact(client, 1)[0]
                proxy._recv_exact(client, password_length)
                self.usernames.append(username)
                client.sendall(b"\x01\x00")
            else:
                client.sendall(b"\x05\x00")
            request = proxy._recv_exact(client, 4)
            assert request[:3] == b"\x05\x01\x00" and request[3] == 3
            length = proxy._recv_exact(client, 1)[0]
            hostname = proxy._recv_exact(client, length)
            port = int.from_bytes(proxy._recv_exact(client, 2), "big")
            self.destinations.append((hostname, port))
            upstream = socket.create_connection(("127.0.0.1", self.target.port), timeout=3)
            client.sendall(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
            client.settimeout(None)
            upstream.settimeout(None)
            proxy._tunnel(client, upstream)
        except OSError:
            pass
        finally:
            client.close()
            if upstream is not None:
                upstream.close()


def _open_tunnel(router_url: str, port: int, hostname: str = "127.0.0.1"):
    parsed = proxy.urllib.parse.urlsplit(router_url)
    client = socket.create_connection((parsed.hostname, parsed.port), timeout=3)
    client.sendall(
        f"CONNECT {hostname}:{port} HTTP/1.1\r\nHost: {hostname}:{port}\r\n\r\n".encode()
    )
    response = proxy._read_headers(client)
    assert b" 200 " in response.split(b"\r\n", 1)[0]
    return client


def _request(client: socket.socket, port: int) -> bytes:
    client.sendall(f"GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n".encode())
    response = bytearray()
    while True:
        chunk = client.recv(4096)
        if not chunk:
            return bytes(response)
        response.extend(chunk)


@pytest.mark.parametrize(
    "value, expected",
    [
        ("https://proxy.test", "https://proxy.test"),
        ("HTTP://proxy.test:3128/", "http://proxy.test:3128"),
        ("socks5://proxy.test", "socks5://proxy.test"),
        ("socks5h://user:pass@proxy.test:1080", "socks5h://user:pass@proxy.test:1080"),
    ],
)
def test_normalize_proxy_url(value, expected):
    assert proxy.normalize_proxy_url(value) == expected


@pytest.mark.parametrize(
    "value",
    [None, "", "ftp://proxy.test", "proxy.test:3128", "http:///x", "http://x:bad"],
)
def test_normalize_proxy_url_rejects_bad_values(value):
    with pytest.raises(ValueError):
        proxy.normalize_proxy_url(value)


def test_proxy_validation_and_display_never_reveal_a_password():
    secret = "very-secret"
    with pytest.raises(ValueError) as caught:
        proxy.normalize_proxy_url(f"http://user:{secret}@proxy.test:bad")
    assert secret not in str(caught.value)

    shown = proxy.display_proxy_url(f"http://user:{secret}@proxy.test:3128")
    assert shown == "http://user:***@proxy.test:3128"
    assert secret not in shown


def test_proxy_environment_pins_https_and_removes_anthropic_bypasses():
    env = {
        "HTTPS_PROXY": "http://old:3128",
        "ALL_PROXY": "socks5://old:1080",
        "NO_PROXY": "*,localhost",
        "no_proxy": "api.anthropic.com,127.0.0.1",
    }
    result = proxy.proxy_environment(env, "http://127.0.0.1:9999")
    assert result["HTTPS_PROXY"] == result["https_proxy"] == "http://127.0.0.1:9999"
    assert "ALL_PROXY" not in result
    assert result["NO_PROXY"] == "localhost"
    assert result["no_proxy"] == "127.0.0.1"


class TestProxyStore(PolicyStoreBase):
    def test_set_list_and_unset(self, temp_home, capsys, monkeypatch):
        switcher = self._fleet(temp_home)
        lookup = {}
        def encode(directory, url):
            lookup["cswap1:fixture"] = url
            return "cswap1:fixture"

        monkeypatch.setattr(proxy.protection, "encode", encode)
        monkeypatch.setattr(proxy.protection, "decode", lambda raw: lookup[raw.decode()])
        num, email, url = switcher.set_account_proxy(
            "2", "http://user:secret@proxy.test:3128"
        )
        assert (num, email, url) == (
            "2", "account-2@example.test", "http://user:secret@proxy.test:3128"
        )
        assert "secret" not in switcher.sequence_file.read_text()
        assert switcher.has_account_proxies()
        assert switcher.account_proxy_url("1") is None

        monkeypatch.setattr("os.geteuid", lambda: 1000, raising=False)
        _proxy_command([])
        output = capsys.readouterr().out
        assert "http://user:***@proxy.test:3128" in output
        assert "secret" not in output

        switcher.set_account_proxy("2", None)
        assert switcher.account_proxy_url("2") is None
        assert not switcher.has_account_proxies()

    def test_invalid_value_leaves_sequence_byte_identical(self, temp_home):
        switcher = self._fleet(temp_home)
        before = switcher.sequence_file.read_bytes()
        with pytest.raises(ValueError):
            switcher.set_account_proxy("2", "ftp://proxy.test")
        assert switcher.sequence_file.read_bytes() == before

    def test_setting_survives_relogin_record_rebuild(self, temp_home):
        switcher = self._fleet(temp_home)
        switcher.set_account_proxy("2", "socks5://proxy.test:1080")
        record = self._record(switcher, "2")
        assert switcher._carried_settings(record)["proxy"] == "socks5://proxy.test:1080"


def test_oauth_open_uses_the_context_accounts_opener(
    monkeypatch, real_open_no_redirect
):
    calls = []

    class _Opener:
        def open(self, request, timeout):
            calls.append((request.full_url, timeout))
            return "response"

    monkeypatch.setattr(oauth, "_proxied_no_redirect_opener", lambda url: _Opener())
    with proxy.route_requests("socks5://proxy.test:1080"):
        result = oauth.open_no_redirect(
            urllib.request.Request("https://api.anthropic.com/api/oauth/usage"), 4
        )
    assert result == "response"
    assert calls == [("https://api.anthropic.com/api/oauth/usage", 4)]


def test_usage_fetch_binds_the_account_proxy(monkeypatch, temp_home):
    switcher = PolicyStoreBase()._fleet(temp_home)
    switcher.set_account_proxy("2", "http://proxy.test:3128")
    monkeypatch.setattr(
        switcher,
        "_fetch_account_usage_routed",
        lambda info, rejected_fp=None, last_usage=None: proxy.current_request_proxy(),
    )
    info = (2, "account-2@example.test", "", "", False, "credentials", "")
    assert switcher._fetch_account_usage(info) == "http://proxy.test:3128"


def test_signin_env_uses_a_stored_accounts_proxy(monkeypatch, tmp_path):
    monkeypatch.setattr(proxy, "local_proxy_url", lambda url: "http://127.0.0.1:9999")
    env = signin.sign_in_env(tmp_path, proxy_url="socks5://proxy.test:1080")
    assert env["HTTPS_PROXY"] == "http://127.0.0.1:9999"


def test_session_proxy_env_is_fixed_or_follows_active(monkeypatch, temp_home):
    switcher = PolicyStoreBase()._fleet(temp_home)
    manager = SessionManager(switcher)
    monkeypatch.setattr(
        proxy,
        "start_detached_proxy",
        lambda sequence, account, parent: f"http://127.0.0.1:9{account or '0'}",
    )
    switcher.set_account_proxy("2", "http://proxy.test:3128")

    fixed = manager._managed_proxy_env({}, account_num="2")
    assert fixed["HTTPS_PROXY"] == "http://127.0.0.1:92"
    assert manager._managed_proxy_env({}, account_num="1") == {}
    with pytest.raises(proxy.ClaudeSwitchError, match="disagree"):
        manager._managed_proxy_env({}, account_num="2", follow_active=True)
    following = manager._managed_proxy_env({}, account_num="1", follow_active=True)
    assert following["HTTPS_PROXY"] == "http://127.0.0.1:90"


def test_http_upstream_connect_and_authentication():
    target = _Target("through-http")
    upstream = _HttpUpstream(target)
    router = proxy.ProxyServer(
        proxy_url=f"http://user:secret@127.0.0.1:{upstream.port}"
    )
    router.start()
    try:
        client = _open_tunnel(router.url, target.port)
        assert _request(client, target.port).endswith(b"through-http")
        client.close()
        assert upstream.targets == [f"127.0.0.1:{target.port}"]
        encoded = base64.b64encode(b"user:secret").decode()
        assert upstream.authorizations == [f"Basic {encoded}"]
    finally:
        router.stop()
        upstream.close()
        target.close()


def test_socks5_upstream_authentication_and_remote_dns():
    target = _Target("through-socks")
    upstream = _SocksUpstream(target)
    router = proxy.ProxyServer(
        proxy_url=f"socks5://user:secret@127.0.0.1:{upstream.port}"
    )
    router.start()
    try:
        client = _open_tunnel(router.url, target.port, "localhost")
        assert _request(client, target.port).endswith(b"through-socks")
        client.close()
        assert upstream.usernames == [b"user"]
        assert upstream.destinations == [(b"localhost", target.port)]
    finally:
        router.stop()
        upstream.close()
        target.close()


def test_active_account_change_drops_tunnels_and_uses_the_new_proxy(tmp_path):
    target = _Target("target")
    first = _HttpUpstream(target)
    second = _HttpUpstream(target)
    sequence = tmp_path / "sequence.json"
    sequence.write_text(json.dumps({
        "activeAccountNumber": 1,
        "accounts": {
            "1": {"proxy": f"http://127.0.0.1:{first.port}"},
            "2": {"proxy": f"http://127.0.0.1:{second.port}"},
        },
    }))
    router = proxy.ProxyServer(sequence_file=sequence)
    router.start()
    try:
        old_client = _open_tunnel(router.url, target.port)
        data = json.loads(sequence.read_text())
        data["activeAccountNumber"] = 2
        atomic_write_text(sequence, json.dumps(data))

        old_client.settimeout(3)
        try:
            closed = old_client.recv(4096) == b""
        except (ConnectionResetError, BrokenPipeError, OSError):
            closed = True
        assert closed
        new_client = _open_tunnel(router.url, target.port)
        assert _request(new_client, target.port).endswith(b"target")
        new_client.close()
        old_client.close()
        assert second.targets == [f"127.0.0.1:{target.port}"]
    finally:
        router.stop()
        first.close()
        second.close()
        target.close()


def test_detached_router_uses_sequence_and_stops_with_its_owner(tmp_path):
    target = _Target("detached")
    sequence = tmp_path / "sequence.json"
    sequence.write_text(json.dumps({
        "activeAccountNumber": 1,
        "accounts": {"1": {}},
    }))
    owner = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
    router_url = None
    try:
        router_url = proxy.start_detached_proxy(sequence, None, owner.pid)
        client = _open_tunnel(router_url, target.port)
        assert _request(client, target.port).endswith(b"detached")
        client.close()
    finally:
        owner.terminate()
        owner.wait(timeout=5)
        target.close()
    assert router_url is not None
    parsed = proxy.urllib.parse.urlsplit(router_url)
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        try:
            probe = socket.create_connection((parsed.hostname, parsed.port), timeout=0.2)
        except OSError:
            break
        probe.close()
        time.sleep(0.05)
    else:
        pytest.fail("detached router outlived its owner")


def test_fixed_session_keeps_its_launch_route_after_slot_edits(tmp_path):
    target = _Target("fixed")
    first = _HttpUpstream(target)
    second = _HttpUpstream(target)
    sequence = tmp_path / "sequence.json"
    sequence.write_text(json.dumps({
        "activeAccountNumber": 1,
        "accounts": {"1": {"proxy": f"http://127.0.0.1:{first.port}"}},
    }))
    router = proxy.ProxyServer(sequence_file=sequence, account="1")
    router.start()
    try:
        sequence.write_text(json.dumps({
            "activeAccountNumber": 1,
            "accounts": {"1": {"proxy": f"http://127.0.0.1:{second.port}"}},
        }))
        time.sleep(2 * proxy._ROUTE_POLL_S)
        client = _open_tunnel(router.url, target.port)
        assert _request(client, target.port).endswith(b"fixed")
        client.close()
        assert first.targets == [f"127.0.0.1:{target.port}"]
        assert second.targets == []
    finally:
        router.stop()
        first.close()
        second.close()
        target.close()


def test_direct_then_proxy_then_direct_without_poll_delay(temp_home):
    switcher = PolicyStoreBase()._fleet(temp_home)
    direct = _Target("direct")
    remote = _Target("proxied")
    upstream = _HttpUpstream(remote)
    switcher.set_account_proxy("2", f"http://127.0.0.1:{upstream.port}")
    router = proxy.ProxyServer(sequence_file=switcher.sequence_file)
    router.start()
    try:
        for slot, expected in [(1, b"direct"), (2, b"proxied"), (1, b"direct")]:
            switcher.switch_to(str(slot), json_output=True)
            with _open_tunnel(router.url, direct.port) as client:
                assert _request(client, direct.port).endswith(expected)
        assert upstream.targets == ["api.anthropic.com:443", f"127.0.0.1:{direct.port}"]
    finally:
        router.stop()
        upstream.close()
        remote.close()
        direct.close()


def test_bad_route_or_refused_proxy_never_reaches_direct_target(tmp_path):
    target = _Target("direct")
    sequence = tmp_path / "sequence.json"
    sequence.write_text(json.dumps({"activeAccountNumber": 1, "accounts": {"1": {}}}))
    router = proxy.ProxyServer(sequence_file=sequence)
    router.start()
    try:
        with socket.socket() as refused:
            refused.bind(("127.0.0.1", 0))
            url = f"http://127.0.0.1:{refused.getsockname()[1]}"
            for record in ({"proxy": url}, {"proxy": ""}, {"proxy": "cswap1:broken"}, None):
                data = {"activeAccountNumber": 2, "accounts": {"2": record}}
                atomic_write_text(sequence, json.dumps(data))
                with socket.create_connection(router._server.server_address, timeout=3) as client:
                    client.sendall(f"CONNECT 127.0.0.1:{target.port} HTTP/1.1\r\n\r\n".encode())
                    assert b" 502 " in proxy._read_headers(client)
    finally:
        router.stop()
        target.close()


def test_oauth_managed_routes_ignore_ambient_proxy_and_exclusions(
    temp_home, monkeypatch, real_open_no_redirect
):
    import http.client

    switcher = PolicyStoreBase()._fleet(temp_home)
    switcher.set_account_proxy("2", "http://proxy.test:3128")
    monkeypatch.setenv("NO_PROXY", "*")
    monkeypatch.setenv("https_proxy", "http://ambient.test:1234")
    monkeypatch.setattr(proxy, "local_proxy_url", lambda url: "http://127.0.0.1:7777")
    calls = []

    def connect(connection):
        calls.append((connection.host, connection.port, connection._tunnel_host))
        raise OSError("test stop before TLS")

    monkeypatch.setattr(http.client.HTTPSConnection, "connect", connect)
    oauth._proxied_no_redirect_opener.cache_clear()
    try:
        for slot in ("1", "2"):
            with proxy.route_requests(switcher.account_route(slot)):
                with pytest.raises(urllib.error.URLError):
                    oauth.open_no_redirect(urllib.request.Request("https://platform.claude.com/"), 1)
        assert calls == [
            ("platform.claude.com", 443, None),
            ("127.0.0.1", 7777, "platform.claude.com"),
        ]
    finally:
        oauth._proxied_no_redirect_opener.cache_clear()


def test_unprotected_store_refuses_proxy_credentials(temp_home):
    switcher = PolicyStoreBase()._fleet(temp_home)
    before = switcher.sequence_file.read_bytes()
    with pytest.raises(proxy.ProxyError, match="cswap protect"):
        switcher.set_account_proxy("2", "http://user:example@proxy.test")
    assert switcher.sequence_file.read_bytes() == before


def test_isolated_direct_launch_clears_ambient_proxies(temp_home):
    switcher = PolicyStoreBase()._fleet(temp_home)
    switcher.set_account_proxy("2", "http://proxy.test:3128")
    env = {"ALL_PROXY": "socks5://ambient", "https_proxy": "http://ambient"}
    assert SessionManager(switcher)._managed_proxy_env(env, account_num="1") == {}


def test_prompt_sets_proxy_without_echo(temp_home, monkeypatch, capsys):
    switcher = PolicyStoreBase()._fleet(temp_home)
    monkeypatch.setattr("os.geteuid", lambda: 1000, raising=False)
    monkeypatch.setattr("getpass.getpass", lambda prompt: "http://user:hidden@proxy.test")
    monkeypatch.setattr(proxy.protection, "encode", lambda *_: "cswap1:prompt")
    monkeypatch.setattr(proxy.protection, "decode", lambda _: "http://user:hidden@proxy.test")
    _proxy_command(["2", "--prompt"])
    output = capsys.readouterr()
    assert "hidden" not in output.out + output.err
    assert switcher._get_sequence_data()["accounts"]["2"]["proxy"] == "cswap1:prompt"


def _assert_blocked(router_url, port):
    parsed = proxy.urllib.parse.urlsplit(router_url)
    with socket.create_connection((parsed.hostname, parsed.port), timeout=3) as client:
        client.sendall(f"CONNECT 127.0.0.1:{port} HTTP/1.1\r\n\r\n".encode())
        assert b" 502 " in proxy._read_headers(client)


def test_blocked_connect_stays_rejected_if_switch_finishes_during_headers(
    tmp_path, monkeypatch
):
    sequence = tmp_path / "sequence.json"
    sequence.write_text(json.dumps({"activeAccountNumber": 1, "accounts": {"1": {}}}))
    marker = tmp_path / proxy._BLOCK
    marker.write_text("switch")
    reading = threading.Event()
    read_headers = proxy._read_headers

    def observe_read(sock):
        reading.set()
        return read_headers(sock)

    monkeypatch.setattr(proxy, "_read_headers", observe_read)
    target = _Target("direct")
    router = proxy.ProxyServer(sequence_file=sequence)
    router.start()
    try:
        with socket.create_connection(router._server.server_address, timeout=3) as client:
            assert reading.wait(3)
            marker.unlink()
            client.sendall(f"CONNECT 127.0.0.1:{target.port} HTTP/1.1\r\n\r\n".encode())
            assert b" 502 " in read_headers(client)
    finally:
        router.stop()
        target.close()


def test_failed_probe_drains_all_default_routers_and_resume_rechecks_login(
    temp_home, monkeypatch
):
    switcher = PolicyStoreBase()._fleet(temp_home)
    switcher.switch_to("1", json_output=True)
    target = _Target("direct")
    routers = [proxy.ProxyServer(sequence_file=switcher.sequence_file) for _ in range(2)]
    for router in routers:
        router.start()
    try:
        with socket.socket() as refused:
            refused.bind(("127.0.0.1", 0))
            switcher.set_account_proxy("2", f"http://127.0.0.1:{refused.getsockname()[1]}")
            clients = [_open_tunnel(router.url, target.port) for router in routers]
            with pytest.raises(proxy.ProxyError, match="check failed"):
                switcher.switch_to("2", json_output=True)
        for client in clients:
            with client:
                try:
                    assert client.recv(1) == b""
                except ConnectionResetError:
                    pass
        assert switcher.current_account_number() == "1"
        for router in routers:
            _assert_blocked(router.url, target.port)
        with monkeypatch.context() as m:
            m.setattr(switcher, "_read_credentials", lambda: "")
            with pytest.raises(proxy.ProxyError, match="confirm live"):
                switcher.resume_proxy_traffic()
        assert proxy.traffic_blocked(switcher.backup_dir)
        monkeypatch.setattr("os.geteuid", lambda: 1000, raising=False)
        _proxy_command(["--resume"])
        for router in routers:
            with _open_tunnel(router.url, target.port) as client:
                assert _request(client, target.port).endswith(b"direct")
    finally:
        for router in routers:
            router.stop()
        target.close()


def test_detached_router_is_blocked_before_credential_write(temp_home, monkeypatch):
    switcher = PolicyStoreBase()._fleet(temp_home)
    switcher.switch_to("1", json_output=True)
    target = _Target("verified")
    upstream = _HttpUpstream(target)
    switcher.set_account_proxy("2", f"http://127.0.0.1:{upstream.port}")
    owner = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
    try:
        url = proxy.start_detached_proxy(switcher.sequence_file, None, owner.pid)
        original = switcher._write_credentials
        observations = []

        def write(*args, **kwargs):
            observations.append(proxy.traffic_blocked(switcher.backup_dir))
            _assert_blocked(url, target.port)
            return original(*args, **kwargs)

        monkeypatch.setattr(switcher, "_write_credentials", write)
        switcher.switch_to("2", json_output=True)
        assert observations == [True]
        with _open_tunnel(url, target.port) as client:
            assert _request(client, target.port).endswith(b"verified")
        assert upstream.targets == ["api.anthropic.com:443", f"127.0.0.1:{target.port}"]
    finally:
        owner.terminate()
        owner.wait(timeout=5)
        upstream.close()
        target.close()


def test_router_timeout_and_stale_probe_leave_block(temp_home, monkeypatch):
    import os

    switcher = PolicyStoreBase()._fleet(temp_home)
    switcher.set_account_proxy("2", "http://proxy.test")
    root = switcher.backup_dir
    stale = root / f".proxy-router-{os.getpid()}-waiting.ack"
    stale.write_text("")
    monkeypatch.setattr(proxy, "_DRAIN_TIMEOUT_S", 0)
    with pytest.raises(proxy.ProxyError, match="confirm shutdown"):
        switcher.switch_to("1", json_output=True)
    assert proxy.traffic_blocked(root)
    stale.unlink()
    first = proxy.SwitchBarrier(root, "1", switcher._get_sequence_data())
    second = proxy.SwitchBarrier(root, "1", switcher._get_sequence_data())
    first.prepare(switcher.lock_file)
    second.prepare(switcher.lock_file)
    with pytest.raises(proxy.ProxyError, match="changed"):
        with first.commit(switcher._get_sequence_data()):
            pytest.fail("stale ticket accepted")
    assert proxy._ticket(root) == second.ticket
    with pytest.raises(RuntimeError):
        with second.commit(switcher._get_sequence_data()):
            raise RuntimeError("interrupted mutation")
    assert proxy.traffic_blocked(root)


def test_https_proxy_validates_certificate_and_tunnels(tmp_path, monkeypatch):
    import shutil
    import ssl

    openssl = shutil.which("openssl")
    if not openssl:
        pytest.skip("OpenSSL command unavailable")
    cert = tmp_path / "cert.pem"
    key = tmp_path / "key.pem"
    config = tmp_path / "cert.conf"
    config.write_text(
        "[req]\ndistinguished_name=dn\nx509_extensions=ext\nprompt=no\n"
        "[dn]\nCN=localhost\n[ext]\nsubjectAltName=IP:127.0.0.1\n"
        "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,digitalSignature,keyEncipherment\n"
        "subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid:always\n"
    )
    subprocess.run(
        [openssl, "req", "-x509", "-nodes", "-newkey", "rsa:2048", "-days", "1",
         "-config", str(config), "-out", str(cert), "-keyout", str(key)],
        capture_output=True, check=True,
    )
    # Keep the test server on stdlib TLS even when CLI tests install
    # truststore's client-side certificate verification into ssl.
    server = SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.load_cert_chain(cert, key)

    class SecureUpstream(_HttpUpstream):
        def handle(self, client):
            try:
                super().handle(server.wrap_socket(client, server_side=True))
            except ssl.SSLError:
                client.close()

    target = _Target("through TLS")
    upstream = SecureUpstream(target)
    url = f"https://user:example@127.0.0.1:{upstream.port}"
    router = proxy.ProxyServer(proxy_url=url)
    router.start()
    try:
        with pytest.raises(ssl.SSLCertVerificationError):
            proxy._open_upstream(url, "localhost", 443)
        assert not upstream.authorizations
        trusted = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        trusted.load_verify_locations(cafile=str(cert))
        monkeypatch.setattr(ssl, "create_default_context", lambda: trusted)
        with _open_tunnel(router.url, target.port) as client:
            assert _request(client, target.port).endswith(b"through TLS")
        assert len(upstream.authorizations) == 1
    finally:
        router.stop()
        upstream.close()
        target.close()


def test_switch_closes_incomplete_connect_before_acknowledgement(temp_home):
    switcher = PolicyStoreBase()._fleet(temp_home)
    switcher.set_account_proxy("2", "http://proxy.test")
    router = proxy.ProxyServer(sequence_file=switcher.sequence_file)
    router.start()
    try:
        with socket.create_connection(router._server.server_address, timeout=3) as client:
            client.sendall(b"CONNECT 127.0.0.1:443 HTTP/1.1\r\n")
            deadline = time.monotonic() + 3
            while not router._opening and time.monotonic() < deadline:
                time.sleep(0.01)
            assert router._opening
            switcher.switch_to("1", json_output=True)
            assert not router._opening
            try:
                assert client.recv(1) == b""
            except ConnectionResetError:
                pass
    finally:
        router.stop()
