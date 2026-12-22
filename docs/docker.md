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

The guest uses `--network none`. Only loopback is configured. The host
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
