# Per-account proxies

Assign each Claude account its own HTTP or SOCKS5 egress proxy:

```bash
cswap proxy 1 --unset               # direct while slot 2 uses a proxy
cswap proxy 2 http://proxy.example:3128
cswap proxy 3 socks5://proxy.example:1080
cswap proxy                         # list routes; passwords are redacted
cswap proxy 2 --prompt              # enter an authenticated URL privately
```

Use [backup protection](../SECURITY.md#backup-protection) before assigning an
authenticated URL. Use `--prompt` to keep credentials out of shell history
and process arguments. Enter the complete URL at the hidden prompt. Percent-encode
reserved characters in the username and password. A proxy operator can see the
target host. HTTP and SOCKS5 authentication do not encrypt the hop to the proxy.
Use a trusted network or a secure tunnel.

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
the newly active account. The router closes old tunnels after a route change;
Claude reconnects through the new route. An in-flight request on an old tunnel
can be interrupted by this reconnect. New tunnels recheck the route immediately.
Existing tunnels are checked every 250 ms, so a switch is not an atomic network
boundary. For strict separation use separate sessions and avoid changing
the default login while it is in use. A disagreement between the recorded
and live slot at launch stops a managed default session. After external
login changes restart with the intended account selected.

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

- `http://` upstreams use HTTP CONNECT. `socks5://` and `socks5h://` upstreams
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
