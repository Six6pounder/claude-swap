# Linux containers and local MCP tools (experimental)

Use a local Docker Engine with Linux containers or Podman. Docker Desktop
on Windows needs Linux container mode. The container runs a Linux Claude
Code CLI. Unreal Editor and the MCP server stay on your machine.

## First launch

Start with an existing subscription slot. From a dedicated project directory:

```bash
cswap docker init
cswap proxy 2 https://proxy.example:443
cswap docker login 2 --require-proxy
cswap docker run 2 --require-proxy
```

For authenticated proxy URLs follow the [proxy instructions](proxy.md).
With Podman put `--engine podman` immediately after `docker` on each command,
for example `cswap docker --engine podman run 2 --require-proxy`.

- `init` builds the image from the packaged Dockerfile in an empty build
  context. The build downloads base images and the pinned Claude Code CLI
  through the engine's network. It does not use a slot's proxy.
- `login` starts a **separate** login in a named volume with no project
  mounted. Use the link and code shown in the terminal. The browser uses its
  own network. Run this once per account, or again to replace that login.
- `run` checks the login email and, when present in the slot, the organization
  before starting the agent. It shares the current directory at `/workspace`
  read-only. Use `--workspace DIR` to choose another folder, `--write` to
  allow edits, and `--` before Claude arguments. Host permissions still
  apply. The image runs as UID 1000.
- On Linux with SELinux, use `--selinux-shared` only on a dedicated project
  copy. This tells the engine to recursively relabel that directory for
  shared container access, including for a read-only mount. Labels persist.
- `cswap docker status` lists running containers. `cswap docker stop 2` stops
  the matching container. Exiting the attached session also stops it.

An unassigned account goes direct. `--require-proxy` refuses to start it.
Each container keeps its launch route. Start a second account in another
terminal. Native account switches, proxy edits and automatic switching do
not retarget a running container. Restart the container to change its proxy.

## Dedicated VPN container

To route Claude and its child processes through a VPN, use a dedicated,
trusted Linux gateway per account. Rebuild the agent with `cswap docker init`.
For example, with an approved [Tailscale exit node](https://tailscale.com/kb/1103/exit-nodes),
replace the example address and choose a DNS resolver reachable over the tunnel.
Run the following on a Docker host with TUN and nftables support. Supply
a single-use Tailscale auth key in the host environment as `TS_AUTHKEY`.
Anyone with engine access can inspect the gateway environment.

```bash
docker run -d --name tailscale-claude-2 --network bridge --dns 1.1.1.1 \
  --device /dev/net/tun --cap-add NET_ADMIN \
  -v tailscale-claude-2-state:/var/lib/tailscale \
  -e TS_STATE_DIR=/var/lib/tailscale -e TS_USERSPACE=false \
  -e TS_AUTHKEY -e TS_AUTH_ONCE=true \
  -e TS_EXTRA_ARGS="--accept-dns=false --exit-node=100.x.y.z" \
  tailscale/tailscale:latest
docker exec tailscale-claude-2 tailscale status
cswap docker login 2 --network-container tailscale-claude-2
cswap docker run 2 --network-container tailscale-claude-2
```

Complete Tailscale authentication before launching Claude. See the
[Tailscale Docker settings](https://tailscale.com/kb/1282/docker) for unattended
startup. Verify the selected exit node after restarting the gateway.
The gateway and its state volume are managed separately from cswap.

- Pass the flag on **every** login and run. It conflicts with an assigned slot
  proxy and `--require-proxy`. Native cswap requests, the login browser and
  host MCP processes retain their own routes.
- The guest shares the gateway's network, including loopback. The HTTPS
  allowlist is disabled. A temporary helper with NET_ADMIN installs an IPv4
  and IPv6 nftables filter in the shared namespace. UID 1000 can send only
  through `tailscale0` and the selected local MCP ports. For another VPN,
  specify its tunnel device with `--vpn-interface wg0` on both commands.
  DNS must also use the tunnel. A loopback DNS stub such as 127.0.0.11
  will be blocked.
- Use a gateway that reserves UID 1000 and the `inet cswap` table for this
  guest. Keep other workloads out of the namespace, as they could reach
  the MCP ports. The filter remains until the namespace is destroyed.
  A privileged gateway can change these rules. With rootless Podman the
  shared mode uses the default UID mapping, so verify project and volume
  permissions before switching modes.
- Startup checks the interface and a blocked loopback datagram. It cannot
  verify the VPN peer or public IP. From another terminal, substitute the
  agent name printed by cswap below and compare with the expected exit IP.

```bash
docker exec AGENT_NAME python3 -c 'import urllib.request as u; print(u.urlopen("https://api.ipify.org", timeout=10).read().decode())'
```

## Unreal Engine or another local stdio server

Install the plugin in the editor and verify its companion MCP server on the
host. Keep the executable and scripts outside the mounted project. Create
`docker-mcp.json` in the [backup directory](../README.md#data-locations).
This example uses a Python server with its own environment. Replace both
paths with the ones for your plugin.

```json
{
  "mcpServers": {
    "unreal": {
      "command": "/opt/unreal-mcp/.venv/bin/python",
      "args": ["/opt/unreal-mcp/server.py"]
    }
  }
}
```

On Windows use absolute paths such as `C:/Tools/UnrealMCP/.venv/Scripts/python.exe`.
Use a native executable, with each argument in a separate string. Start
Unreal Editor and select the registered server explicitly:

```bash
cswap docker run 2 --require-proxy --mcp unreal
```

Repeat `--mcp NAME` for another server. Only local **stdio** servers are
supported. The bridge carries MCP messages to a host process. The host
process can talk to the editor on its usual loopback port. A plugin TCP port
alone is not a stdio MCP server. The host process starts in your home directory
with a limited environment and can access your host files and network.
Only enable trusted servers. A tool capable of running arbitrary host code
can act with your permissions. Read-only project mounts do not restrict MCP
actions. Any process in the guest can invoke a selected server.

## Network and data boundaries

By default the guest uses `--network none`. Only loopback is configured. The host
accepts HTTPS CONNECT on port 443 for `api.anthropic.com`, `claude.ai`,
`claude.com`, `platform.claude.com` and `sso.claude.com` through the selected
route. It checks the requested destination without inspecting TLS contents.
Package downloads, general web browsing, arbitrary TCP and remote MCP servers
are outside this allowlist. Commands that need these may fail. Neither
the browser nor host MCP processes are routed by this gateway.

The host passes no account backup, upstream password or engine socket to
the container. Share a clean project directory. A bind mount exposes its
contents including secrets and local sockets. Writable mounts can change
files later executed by host tools.

The engine volume holds the guest's own Claude login and history. Treat it
as sensitive. `cswap protect` covers the host backups only. Stopping, removing
a slot or purging cswap leaves engine volumes intact. Record the container
name printed on launch. Its volume is named `<container-name>-home`. Manage
it with the same container engine. Deleting it loses that login and history.

## Local verification

After building the image, set `CSWAP_TEST_ENGINE=docker` or
`CSWAP_TEST_ENGINE=podman` and run `uv run pytest -n0 tests/test_docker_runtime.py`.
The engine must be reachable from the temporary test home, for example via a
local Podman service socket. Tests use disposable volumes and a simulated
stdio MCP server. No Claude login or editor is needed.
