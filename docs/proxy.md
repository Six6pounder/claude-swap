# Per-account proxies

Assign each Claude account its own HTTP, HTTPS or SOCKS5 egress proxy:

```bash
cswap proxy 1 --unset               # direct while slot 2 uses a proxy
cswap proxy 2 https://proxy.example:443
cswap proxy 3 socks5://proxy.example:1080
cswap proxy                         # list routes; passwords are redacted
cswap proxy 2 --prompt              # enter an authenticated URL privately
```

Use [backup protection](../SECURITY.md#backup-protection) before assigning an
authenticated URL. Use `--prompt` to keep credentials out of shell history
and process arguments. Enter the complete URL at the hidden prompt. Percent-encode
reserved characters in the username and password. A proxy operator can see the
target host. HTTP and SOCKS5 authentication do not encrypt the hop to the proxy.
Use a trusted network or a secure tunnel. For a TLS-enabled proxy use
`https://`. The client checks the certificate and hostname before sending
proxy credentials. A failed TLS handshake stops the connection.

Start Claude with `cswap run` after assigning or changing a proxy:

```bash
cswap run 2
```

The launch receives a loopback `HTTPS_PROXY` address. The local router opens
HTTPS CONNECT tunnels through the account's upstream. A configured proxy is
fail-closed: if it cannot connect, the request fails rather than escaping over
a direct connection.

## Default and isolated sessions

An isolated session for a non-default account stays pinned to that account's
proxy. Automatic or manual switching of the default login does not reroute it.

When the requested account is already the default login, `cswap run` launches
plain Claude on that login. Its router follows `activeAccountNumber` in
`sequence.json`, so both `cswap switch` and `cswap auto` change its upstream to
the newly active account. A disagreement between the recorded and live slot
at launch stops a managed default session. After external login changes
restart with the intended account selected.

## Switching and recovery

Restart all `cswap run` sessions after upgrading or assigning the first proxy.
Only default routers started with this version implement the switch barrier.
The barrier runs automatically when the store has a proxy assignment.

1. Default routers refuse new CONNECT requests, close active tunnels and
   drain pending handshakes. The switch waits up to 20 seconds for all
   registered routers to acknowledge. In-flight requests can be interrupted.
2. Before changing the live login, cswap tests the target proxy by asking for
   a tunnel to `api.anthropic.com:443`. It closes the tunnel without sending
   a Claude token. A direct target requires no proxy check.
3. The switch rechecks the target and the switch ticket, then changes the
   login. Traffic resumes on the new route after a successful switch.

A timeout or failed proxy check leaves the login unchanged and default
traffic blocked. A failed write or interrupted switch also leaves the block
in place, even after restarting the router. Check the active account and
proxy settings. Retry the switch or run `cswap proxy --resume` to recheck
the recorded account's route and live login without switching. Selecting
the already active account can be a no-op. Do not delete the marker manually.

The check establishes proxy reachability at that moment. It does not measure
the public IP or inspect which credential a client holds in memory. The block
applies to managed default HTTPS tunnels only. Independent session profiles,
cswap's account-specific requests and clients that ignore `HTTPS_PROXY` are
outside it. For strict separation use separate sessions and avoid changing
the default login while it is in use.

Bare `cswap run` on the default login follows switches the same way. An account
without a proxy uses a direct route while another account's proxy is active.

The launch router binds only to `127.0.0.1` and stops when its owner exits.
It accepts CONNECT from other local processes without authentication. Avoid
this feature on shared hosts. A process using the router can use its network
route. In-process routers for cswap requests last until cswap exits.
Starting Claude directly, or an already-running Claude process, does not pick
up the managed route: launch it through `cswap run` after configuring proxies.

## cswap's own requests

Usage checks, OAuth profile lookups, and token refreshes use the proxy assigned
to the account whose credential is involved. Re-login with `cswap login
NUM|EMAIL` also gives Claude Code's sign-in process that account's route.
Parallel usage workers can therefore use different upstreams independently.
An external browser, new sign-ins without a slot, and unrelated applications
are outside this policy.

## URL and storage rules

- `http://` and `https://` use CONNECT (default ports 80 and 443).
  `socks5://` and `socks5h://` upstreams
  use SOCKS5 with remote DNS. Username/password authentication is supported.
- Only HTTPS is placed through the managed router for Claude. The router is a
  CONNECT tunnel, not a TLS-intercepting proxy.
- URLs with user information require `cswap protect` on Linux or Windows.
  The encrypted URL is stored in `sequence.json`. URLs without user information
  remain readable. Listings mask passwords. Decrypted routes may remain cached
  in memory until the process exits. Restart sessions after editing credentials.
- Exports omit proxies. Replacing an existing account by import keeps its local
  route. Set the route again when importing on a new machine.
- When any account has a proxy, unassigned accounts go direct. Managed launches
  clear inherited proxy variables and retain only loopback entries in
  `NO_PROXY`. With no assignments, normal environment settings apply.
- This feature manages proxy routes, not VPN interfaces or system VPN settings.
