"""Isolated guest, fixed host routes and named MCP permissions."""

import json
import os
import shutil
import socket
import subprocess
import sys
import uuid
from unittest.mock import patch

import pytest

from claude_swap import cli, docker_runtime as runtime
from claude_swap.exceptions import ClaudeSwitchError
from tests.test_account_policy_store import PolicyStoreBase
from tests.test_proxy import _HttpUpstream, _Target


def test_launch_has_no_external_network_or_host_home(temp_home):
    args = runtime._launch_args("docker", "example", 1)
    assert args[args.index("--network") + 1] == "none"
    assert "--cap-drop=ALL" in args
    assert "--log-driver=none" in args
    assert "--read-only" in args
    assert args.count("--mount") == 1
    assert "type=volume,src=example-home,dst=/home/agent" in args
    assert "docker.sock" not in str(args)
    assert str(temp_home) not in str(args)
    assert runtime._identity(temp_home, "a@example.test", "a") != runtime._identity(
        temp_home, "a@example.test", "b"
    )


def test_workspace_is_read_only_unless_requested(temp_home):
    project = temp_home / "project"
    project.mkdir()
    root = temp_home / "backups"
    assert runtime._workspace(project, root, False).endswith(",readonly")
    assert not runtime._workspace(project, root, True).endswith(",readonly")
    for unsafe in (temp_home, temp_home / ".claude"):
        with pytest.raises(ClaudeSwitchError):
            runtime._workspace(unsafe, root, True)


def test_mcp_requires_explicit_selection_and_absolute_executable(temp_home):
    (temp_home / "docker-mcp.json").write_text(json.dumps({
        "mcpServers": {"unreal": {"command": sys.executable}, "bad": {"command": "tool"}}
    }))
    services, config = runtime._services(temp_home, None, [])
    assert len(services) == 1
    assert not json.loads(config)["mcpServers"]
    for names in (["missing"], ["bad"], ["unreal", "unreal"]):
        with pytest.raises(ClaudeSwitchError):
            runtime._services(temp_home, None, names)
    services, config = runtime._services(temp_home, None, ["unreal"])
    assert len(services) == 2
    assert list(json.loads(config)["mcpServers"]) == ["unreal"]


def test_wrong_login_never_launches_agent():
    status = {"loggedIn": True, "authMethod": "claude.ai", "email": "a", "orgId": "1"}
    with patch.object(subprocess, "run", return_value=subprocess.CompletedProcess(
        [], 0, stdout=json.dumps(status)
    )):
        runtime._check_login("docker", "name", "a", "1")
        for email, org in (("b", "1"), ("a", "2")):
            with pytest.raises(ClaudeSwitchError):
                runtime._check_login("docker", "name", email, org)


def test_require_proxy_blocks_before_launch(temp_home, monkeypatch):
    switcher = PolicyStoreBase()._fleet(temp_home)
    monkeypatch.setattr(cli, "ClaudeAccountSwitcher", lambda: switcher)
    monkeypatch.setattr(shutil, "which", lambda name: name)
    monkeypatch.setattr(runtime, "_container", lambda *_: pytest.fail("unexpected launch"))
    with pytest.raises(SystemExit) as exc:
        cli._docker_command(["run", "1", "--require-proxy"])
    assert exc.value.code == 1


def test_disallowed_destination_never_dials_host(monkeypatch):
    monkeypatch.setattr(runtime.proxy, "_open_upstream", lambda *_: pytest.fail("dialled"))
    for dest in ("127.0.0.1:443", "api.anthropic.com:22", "unexpected.test:443"):
        client, server = socket.socketpair()
        with client:
            client.sendall(f"CONNECT {dest} HTTP/1.1\r\n\r\n".encode())
            runtime._https(server, None)
            assert b"403" in client.recv(256)


_MCP = """
import json, sys
for line in sys.stdin:
    msg = json.loads(line)
    if "id" not in msg:
        continue
    if msg["method"] == "initialize":
        result = {"protocolVersion": "2025-03-26", "capabilities": {"tools": {}},
                  "serverInfo": {"name": "local", "version": "1"}}
    elif msg["method"] == "tools/list":
        result = {"tools": [{"name": "scene", "inputSchema": {"type": "object"}}]}
    else:
        result = {"content": [{"type": "text", "text": "test scene"}]}
    print(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": result}), flush=True)
"""


def _mcp_roundtrip(config, execute):
    opts = json.loads(config)["mcpServers"]["unreal"]
    calls = [
        {"id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26",
         "capabilities": {}, "clientInfo": {"name": "test", "version": "1"}}},
        {"method": "notifications/initialized"},
        {"id": 2, "method": "tools/list"},
        {"id": 3, "method": "tools/call", "params": {"name": "scene", "arguments": {}}},
    ]
    script = """
import subprocess, sys, json
p = subprocess.Popen([sys.executable, *json.loads(sys.argv[1])],
                     stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
try:
    for call in json.loads(sys.argv[2]):
        print(json.dumps(dict(call, jsonrpc='2.0')), file=p.stdin, flush=True)
        if 'id' in call:
            print(p.stdout.readline().strip(), flush=True)
finally:
    p.terminate()
    p.wait()
"""
    output = execute(["python3", "-c", script, json.dumps(opts["args"]), json.dumps(calls)])
    results = [json.loads(line)["result"] for line in output.splitlines()]
    assert results[0]["serverInfo"]["name"] == "local"
    assert results[1]["tools"][0]["name"] == "scene"
    assert results[2]["content"][0]["text"] == "test scene"


@pytest.mark.skipif(os.environ.get("CSWAP_TEST_ENGINE") not in ("docker", "podman"),
                    reason="requires a local engine and cswap docker init")
def test_real_container_gateway_and_volumes(temp_home):
    engine = shutil.which(os.environ["CSWAP_TEST_ENGINE"])
    assert engine
    names = ["cswap-test-" + uuid.uuid4().hex for _ in range(2)]
    root = temp_home / "backups"
    root.mkdir()
    (root / "docker-mcp.json").write_text(json.dumps({
        "mcpServers": {"unreal": {"command": sys.executable, "args": ["-I", "-c", _MCP]}}
    }))
    target = _Target("proxied")
    upstream = _HttpUpstream(target)
    services, config = runtime._services(root, f"http://127.0.0.1:{upstream.port}", ["unreal"])

    def execute(args):
        return subprocess.run([engine, "exec", names[0], *args], capture_output=True,
                              check=True, timeout=15).stdout

    try:
        project = temp_home / "project"
        project.mkdir()
        (project / "fixture").write_text("readonly")
        workspace = runtime._workspace(project, root, False, relabel=sys.platform == "linux")
        with runtime._container(engine, names[0], services, workspace):
            assert b"2.1.355" in execute(["claude", "--version"])
            with pytest.raises(ClaudeSwitchError, match="login missing"):
                runtime._check_login(engine, names[0], "test@example.test", "")
            execute(["python3", "-c", """
from pathlib import Path
source = Path("/workspace/fixture")
assert source.read_text() == "readonly"
try:
    source.write_text("changed")
except OSError:
    pass
else:
    raise AssertionError("workspace is writable")
"""])
            _mcp_roundtrip(config, execute)
            execute(["python3", "-c", """
import os, socket
assert os.listdir('/sys/class/net') == ['lo']
assert socket.socket().connect_ex(('192.0.2.1', 443)) != 0
with socket.create_connection(('127.0.0.1', 18080), timeout=5) as sock:
    sock.sendall(b'CONNECT api.anthropic.com:443 HTTP/1.1\\r\\n\\r\\n')
    assert b'200' in sock.recv(256)
    sock.sendall(b'GET / HTTP/1.1\\r\\n\\r\\n')
    assert b'proxied' in sock.recv(4096)
open('/home/agent/marker', 'w').close()
"""])
            assert upstream.targets[-1] == "api.anthropic.com:443"
            with runtime._container(engine, names[1], services):
                subprocess.run([engine, "exec", names[1], "test", "!", "-e",
                                "/home/agent/marker"], check=True, timeout=10)
        with runtime._container(engine, names[0], services):
            execute(["test", "-f", "/home/agent/marker"])
    finally:
        upstream.close()
        target.close()
        for name in names:
            subprocess.run([engine, "volume", "rm", name + "-home"], capture_output=True)


def test_shared_launch_has_no_host_https_bridge(temp_home):
    services, config = runtime._services(temp_home, None, [], shared=True)
    assert services == []
    args = runtime._launch_args("docker", "agent", 0, gateway="vpn")
    assert args[args.index("--network") + 1] == "container:vpn"
    assert "HTTPS_PROXY=" in args and "https_proxy=" in args
    assert "--cap-drop=ALL" in args and "--cap-add=NET_ADMIN" not in args
    (temp_home / "docker-mcp.json").write_text(json.dumps({
        "mcpServers": {"test": {"command": sys.executable}}
    }))
    services, config = runtime._services(temp_home, None, ["test"], shared=True)
    assert len(services) == 1
    assert json.loads(config)["mcpServers"]["test"]["args"][-1] == "18080"


@pytest.mark.parametrize("state", ["false bridge", "true host", "true container:other"])
def test_gateway_requires_independent_running_network(state):
    result = subprocess.CompletedProcess([], 0, stdout="a" * 64 + " " + state)
    with patch.object(subprocess, "run", return_value=result):
        with pytest.raises(ClaudeSwitchError):
            runtime._gateway("docker", "vpn", "tailscale0")


@pytest.mark.parametrize("interface", ["lo", "", 'tun0" accept', "eth*"])
def test_invalid_interface_rejected_before_inspect(interface):
    with pytest.raises(ClaudeSwitchError):
        runtime._gateway("docker", "vpn", interface)


def test_failed_firewall_stops_launch():
    with patch.object(subprocess, "run", return_value=subprocess.CompletedProcess([], 1)) as run:
        with pytest.raises(ClaudeSwitchError, match="firewall"):
            runtime._guard_network("docker", "agent", "tailscale0", 0)
        rules = run.call_args.kwargs["input"]
        assert "table inet cswap" in rules
        assert 'meta skuid 1000 oifname != "tailscale0" reject' in rules
        assert "container:agent" in run.call_args.args[0]
        assert run.call_count == 1


@pytest.mark.skipif(os.environ.get("CSWAP_TEST_ENGINE") not in ("docker", "podman"),
                    reason="requires a local engine and cswap docker init")
def test_shared_network_filter(temp_home):
    engine = shutil.which(os.environ["CSWAP_TEST_ENGINE"])
    name = "cswap-test-" + uuid.uuid4().hex
    gateway = subprocess.check_output([
        engine, "run", "--rm", "-d", "--pull=never", "--network", "bridge", runtime.IMAGE, "sleep", "120"
    ], text=True).strip()
    try:
        assert runtime._gateway(engine, gateway, "eth0") == gateway
        (temp_home / "docker-mcp.json").write_text(json.dumps({
            "mcpServers": {"unreal": {"command": sys.executable, "args": ["-I", "-c", _MCP]}}
        }))
        services, config = runtime._services(temp_home, None, ["unreal"], shared=True)
        with runtime._container(engine, name, services, gateway=gateway, interface="eth0"):
            def execute(args):
                return subprocess.run([engine, "exec", name, *args], capture_output=True,
                                      check=True, timeout=15).stdout

            _mcp_roundtrip(config, execute)
            subprocess.run([engine, "exec", name, "python3", "-c", """
import socket
with socket.socket() as listener:
    listener.bind(("127.0.0.1", 0))
    listener.listen()
    with socket.socket() as client:
        client.settimeout(2)
        assert client.connect_ex(listener.getsockname()) != 0
"""], check=True, timeout=10)
        with pytest.raises(ClaudeSwitchError, match="interface"):
            with runtime._container(engine, name, [], gateway=gateway, interface="missing0"):
                pytest.fail("launched without interface")
    finally:
        subprocess.run([engine, "rm", "-f", "-t", "0", gateway], capture_output=True)
        subprocess.run([engine, "volume", "rm", name + "-home"], capture_output=True)


@pytest.mark.parametrize("action", ["login", "run"])
def test_shared_cli_routes_only_through_gateway(temp_home, monkeypatch, action):
    switcher = PolicyStoreBase()._fleet(temp_home)
    monkeypatch.setattr(cli, "ClaudeAccountSwitcher", lambda: switcher)
    monkeypatch.setattr(shutil, "which", lambda name: name)
    project = temp_home / "project"
    project.mkdir()
    monkeypatch.chdir(project)
    argv = [action, "1", "--network-container", "vpn", "--vpn-interface", "wg0"]
    with patch.object(runtime, "_gateway", return_value="a" * 64) as gateway, \
            patch.object(runtime, "_container") as container, \
            patch.object(runtime, "_check_login"), patch.object(runtime, "_exec", return_value=0):
        with pytest.raises(SystemExit) as exc:
            cli._docker_command(argv)
        assert exc.value.code == 0
        gateway.assert_called_once_with("docker", "vpn", "wg0")
        assert container.call_args.args[2] == []
        assert container.call_args.args[-2:] == ("a" * 64, "wg0")
        with patch.object(runtime.proxy, "record_proxy", return_value="http://proxy.test"):
            with pytest.raises(SystemExit) as exc:
                cli._docker_command(argv)
            assert exc.value.code == 1
        container.assert_called_once()
