"""One fixed-route Linux container per account, with a separate login volume.

By default the agent has only loopback. A Python listener in the container forwards
streams over the engine's attached pipes. Only the host opens the upstream
proxy and starts explicitly selected local MCP servers. Never mount a slot
or copy refresh tokens into a container.

Shared networking replaces HTTPS forwarding with a dedicated VPN namespace.
A short-lived helper installs an output filter there before any Claude exec.
The gateway must preserve that filter and reserve UID 1000 for the guest.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

from claude_swap import docker_bridge as bridge, paths, proxy
from claude_swap.exceptions import ClaudeSwitchError

IMAGE = "localhost/cswap-agent:2.1.355-net"
_LABEL = "io.claude-swap.runtime"
_ALLOWED = {
    "api.anthropic.com", "platform.claude.com", "claude.ai",
    "claude.com", "sso.claude.com",
}
_STDIO = """
import os, socket, sys, threading
sock = socket.create_connection(("127.0.0.1", int(sys.argv[1])))
def forward():
    while data := os.read(0, 32768):
        sock.sendall(data)
    sock.shutdown(socket.SHUT_WR)
threading.Thread(target=forward, daemon=True).start()
while data := sock.recv(32768):
    sys.stdout.buffer.write(data)
    sys.stdout.buffer.flush()
"""


def _https(client, route):
    with client:
        try:
            client.settimeout(15)
            host, port = proxy._connect_target(proxy._read_headers(client))
            if port != 443 or host not in _ALLOWED:
                client.sendall(b"HTTP/1.1 403 Forbidden\r\n\r\n")
                return
            upstream = proxy._open_upstream(route, host, port)
        except (OSError, ValueError, proxy.ProxyError):
            with contextlib.suppress(OSError):
                client.sendall(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
            return
        with upstream, contextlib.suppress(OSError, ValueError):
            client.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            client.settimeout(None)
            upstream.settimeout(None)
            proxy._tunnel(client, upstream)


def _stdio(client, command):
    """The host binds a single fixed argv to this channel before launch."""
    env = {key: value for key, value in os.environ.items() if key.upper() in {
        "HOME", "PATH", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "SYSTEMROOT",
        "TEMP", "TMP", "TMPDIR", "LANG", "USER", "USERNAME", "WINDIR",
    }}
    with client, contextlib.suppress(OSError):
        with subprocess.Popen(
            command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, cwd=Path.home(), env=env,
        ) as process:
            def output():
                with contextlib.suppress(OSError, ValueError):
                    while data := process.stdout.read1(32768):
                        client.sendall(data)
                with contextlib.suppress(OSError):
                    client.shutdown(socket.SHUT_RDWR)

            worker = bridge.background(output)
            try:
                while data := client.recv(32768):
                    process.stdin.write(data)
                    process.stdin.flush()
            finally:
                if process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=2)
                    except subprocess.TimeoutExpired:
                        process.kill()
                worker.join(timeout=2)


def _server(command):
    # A guest can reconnect but cannot spawn concurrent copies of a host tool.
    busy = threading.Lock()

    def serve(client):
        if not busy.acquire(blocking=False):
            client.close()
            return
        try:
            _stdio(client, command)
        finally:
            busy.release()

    return serve


def _services(root, route, names, shared=False):
    services = [] if shared else [lambda client: _https(client, route)]
    servers = {}
    if names:
        config = root / "docker-mcp.json"
        if config.is_symlink() or not config.is_file():
            raise ClaudeSwitchError("Configure local MCP commands in docker-mcp.json first")
        try:
            registered = json.loads(config.read_text(encoding="utf-8"))["mcpServers"]
        except (KeyError, TypeError, ValueError):
            raise ClaudeSwitchError("Invalid docker-mcp.json") from None
        for name in names:
            entry = registered.get(name) if isinstance(registered, dict) else None
            if (not isinstance(entry, dict) or not re.fullmatch(r"[a-zA-Z0-9_-]+", name)
                    or name in servers or len(servers) >= 32):
                raise ClaudeSwitchError("Unknown, duplicate or invalid MCP selection")
            exe = entry.get("command")
            args = entry.get("args", [])
            if (not isinstance(exe, str) or not Path(exe).is_absolute()
                    or not Path(exe).is_file() or not isinstance(args, list)
                    or not all(isinstance(arg, str) for arg in args)):
                raise ClaudeSwitchError("MCP needs an absolute executable and a list of arguments")
            port = bridge.BASE_PORT + len(services)
            servers[name] = {
                "type": "stdio", "command": "/usr/local/bin/python3",
                "args": ["-I", "-c", _STDIO, str(port)],
            }
            services.append(_server([exe, *args]))
    return services, json.dumps({"mcpServers": servers})


def _identity(root, email, org):
    key = json.dumps([str(root.resolve()), email.lower(), org]).encode()
    return "cswap-" + hashlib.sha256(key).hexdigest()[:24]


def _workspace(directory, root, writable, relabel=False):
    path = Path(directory).resolve(strict=True)
    protected = (root, paths.get_claude_config_home(), Path.home() / ".claude",
                 Path.home() / ".ssh", Path.home() / ".docker")
    if (not path.is_dir() or any(c in str(path) for c in ',\r\n"') or path == path.parent
            or path == Path.home().resolve()
            or any(path == p.resolve() or path in p.resolve().parents
                   or p.resolve() in path.parents for p in protected)):
        raise ClaudeSwitchError("Choose a project directory separate from private application data")
    if relabel:
        if sys.platform != "linux" or ":" in str(path):
            raise ClaudeSwitchError("--selinux-shared needs a local Linux project path")
        return f"{path}:/workspace:{'rw' if writable else 'ro'},z"
    return f"type=bind,src={path},dst=/workspace" + ("" if writable else ",readonly")


def _gateway(engine, name, interface):
    if (not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]*", name)
            or not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,14}", interface)
            or interface == "lo"):
        raise ClaudeSwitchError("Invalid VPN container or interface")
    result = subprocess.run(
        [engine, "container", "inspect", "--format",
         "{{.Id}} {{.State.Running}} {{.HostConfig.NetworkMode}}", name],
        capture_output=True, text=True, timeout=15,
    )
    fields = result.stdout.split()
    if (result.returncode or len(fields) != 3 or fields[1] != "true"
            or not re.fullmatch("[0-9a-f]{64}", fields[0])
            or fields[2] == "host" or fields[2].startswith(("container:", "ns:"))):
        raise ClaudeSwitchError("Expected a running VPN container with its own network")
    return fields[0]


_CHECK_NETWORK = """
import socket, sys
socket.if_nametoindex(sys.argv[1])
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
    try:
        probe.sendto(b"", ("127.0.0.1", 9))
    except PermissionError:
        pass
    else:
        sys.exit(1)
"""


def _guard_network(engine, name, interface, count):
    # Keep the filter until the dedicated namespace disappears, even on a crash.
    rules = [
        "add table inet cswap",
        "flush table inet cswap",
        "add chain inet cswap output { type filter hook output priority 100; policy accept; }",
    ]
    prefix = "add rule inet cswap output meta skuid 1000"
    if count:
        ports = f"{bridge.BASE_PORT}-{bridge.BASE_PORT + count - 1}"
        local = f'{prefix} oifname "lo" ip daddr 127.0.0.1'
        rules.append(f"{local} tcp dport {ports} accept")
        rules.append(f"{local} ct direction reply tcp sport {ports} accept")
    rules.append(f'{prefix} oifname != "{interface}" reject')
    result = subprocess.run([
        engine, "run", "--rm", "-i", "--network", f"container:{name}",
        "--pull=never", "--user", "0", "--cap-drop=ALL", "--cap-add=NET_ADMIN",
        "--security-opt=no-new-privileges", "--read-only", IMAGE, "nft", "-f", "-",
    ], input="\n".join(rules) + "\n", text=True, timeout=30)
    if result.returncode:
        raise ClaudeSwitchError("Cannot install VPN firewall. Check the gateway and rebuild with cswap docker init.")
    check = subprocess.run([
        engine, "exec", name, "python3", "-I", "-c",
        _CHECK_NETWORK, interface,
    ], capture_output=True, timeout=10)
    if check.returncode:
        raise ClaudeSwitchError("VPN interface or firewall unavailable in the shared network")


def _launch_args(engine, name, count, workspace=None, gateway=None):
    endpoint = "" if gateway else f"http://127.0.0.1:{bridge.BASE_PORT}"
    args = [
        engine, "run", "--rm", "-i", "--name", name, "--label", f"{_LABEL}={name}",
        "--network", f"container:{gateway}" if gateway else "none", "--log-driver=none",
        "--cap-drop=ALL", "--security-opt=no-new-privileges",
        "--read-only", "--tmpfs", "/tmp:rw,nosuid,nodev", "--pids-limit", "256",
        "--pull=never", "--user", "1000:1000",
        "--mount", f"type=volume,src={name}-home,dst=/home/agent",
        "--env", f"HTTPS_PROXY={endpoint}",
        "--env", f"https_proxy={endpoint}",
        "--env", "NO_PROXY=localhost,127.0.0.1", "--env", "no_proxy=localhost,127.0.0.1",
        "--env", "HTTP_PROXY=", "--env", "http_proxy=", "--env", "BROWSER=true",
        "--env", "ALL_PROXY=", "--env", "all_proxy=",
        "--env", "DISABLE_AUTOUPDATER=1",
    ]
    if Path(engine).stem == "podman":
        args.append("--http-proxy=false")
        if not gateway:
            args.append("--userns=keep-id:uid=1000,gid=1000")
    if workspace:
        args += ["--mount" if workspace.startswith("type=bind,") else "--volume", workspace]
    source = Path(bridge.__file__).read_text(encoding="utf-8")
    return [*args, IMAGE, "python3", "-I", "-c", source, str(count)]


@contextlib.contextmanager
def _container(engine, name, services, workspace=None, gateway=None, interface="tailscale0"):
    args = _launch_args(engine, name, len(services), workspace, gateway)
    with subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as proc:
        worker = None
        try:
            if proc.stdout.readline(16) != b"ready\n":
                raise ClaudeSwitchError("Container startup failed. Check cswap docker init and status.")
            if gateway:
                _guard_network(engine, name, interface, len(services))
            link = bridge.Bridge(proc.stdout, proc.stdin, services)
            worker = bridge.background(link.run)
            yield
        finally:
            with contextlib.suppress(OSError):
                proc.stdin.close()
            try:
                proc.wait(timeout=8)
            except subprocess.TimeoutExpired:
                proc.kill()
            if worker:
                worker.join(timeout=3)


def _exec(engine, name, args):
    tty = ["-t"] if sys.stdin.isatty() and sys.stdout.isatty() else []
    return subprocess.run([engine, "exec", "-i", *tty, name, "claude", *args]).returncode


def _check_login(engine, name, email, org):
    result = subprocess.run(
        [engine, "exec", "--workdir", "/home/agent", name, "claude", "auth", "status", "--json"],
        capture_output=True, timeout=30,
    )
    try:
        status = json.loads(result.stdout)
    except ValueError:
        status = None
    if (result.returncode or not isinstance(status, dict)
            or status.get("loggedIn") is not True or status.get("authMethod") != "claude.ai"
            or status.get("email") != email or (org and status.get("orgId") != org)):
        raise ClaudeSwitchError("Container login missing or mismatched. Run cswap docker login ACCOUNT.")


def execute(switcher, args, tail):
    engine = shutil.which(args.engine)
    if not engine:
        raise ClaudeSwitchError(f"{args.engine} is unavailable")
    if args.action == "init":
        with tempfile.TemporaryDirectory() as context:
            shutil.copyfile(Path(__file__).with_name("Dockerfile"), Path(context) / "Dockerfile")
            return subprocess.run([engine, "build", "-t", IMAGE, context]).returncode
    if args.action == "status":
        return subprocess.run([engine, "ps", "--filter", f"label={_LABEL}",
                               "--format", "{{.Names}}  {{.Status}}"]).returncode

    slot, email, org = switcher.resolve_account(args.account)
    name = _identity(switcher.backup_dir, email, org)
    if args.action == "stop":
        result = subprocess.run(
            [engine, "ps", "--filter", f"label={_LABEL}={name}", "--quiet"],
            capture_output=True, text=True,
        )
        if result.returncode or not re.fullmatch(r"[a-f0-9]{12,64}", result.stdout.strip()):
            raise ClaudeSwitchError("No matching running container")
        return subprocess.run([engine, "stop", result.stdout.strip()]).returncode

    data = switcher._get_sequence_data() or {}
    record = data.get("accounts", {}).get(slot)
    if not record or (record.get("email"), record.get("organizationUuid") or "") != (email, org):
        raise ClaudeSwitchError("Account changed during launch. Retry.")
    if record.get("kind") == "api_key":
        raise ClaudeSwitchError("Container login requires a Claude subscription account")
    route = proxy.record_proxy(record)
    if not route and args.require_proxy:
        raise ClaudeSwitchError("This account has no assigned proxy")
    gateway = None
    interface = args.vpn_interface if args.vpn_interface is not None else "tailscale0"
    if args.network_container is not None:
        if route:
            raise ClaudeSwitchError("Shared networking conflicts with the assigned account proxy")
        gateway = _gateway(engine, args.network_container, interface)
    elif args.vpn_interface is not None:
        raise ClaudeSwitchError("--vpn-interface requires --network-container")
    services, config = _services(switcher.backup_dir, route or None, args.mcp, bool(gateway))
    workspace = None
    if args.action == "run":
        workspace = _workspace(
            args.workspace, switcher.backup_dir, args.write, args.selinux_shared
        )
    mode = f"VPN {gateway[:12]} via {interface}" if gateway else ("proxy" if route else "direct")
    print(f"{name} — {mode}", file=sys.stderr)
    with _container(engine, name, services, workspace, gateway, interface):
        if args.action == "login":
            code = _exec(engine, name, ["auth", "login", "--email", email])
            if code:
                return code
        _check_login(engine, name, email, org)
        if args.action == "login":
            return 0
        return _exec(engine, name, ["--strict-mcp-config", "--mcp-config", config, *tail])
