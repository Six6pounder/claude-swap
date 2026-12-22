# Security

claude-swap stores login credentials. If you find a flaw in how it stores, moves or exposes them, please report it privately and not in a public issue.

## Reporting a vulnerability

Use [Report a vulnerability](https://github.com/realiti4/claude-swap/security/advisories/new) on GitHub. Only the maintainer can see the report.

Say which cswap version and operating system you used and how to reproduce the problem. Do not include a token, an API key or the contents of a credential file.

I maintain claude-swap in my spare time, so a reply can take a while. Fixes go into the next release; older releases are not patched.

## What is not a vulnerability

A program that runs as your own user can read the credentials cswap stores. The same is true of the login Claude Code keeps for itself, and cswap does not try to protect against it.

Anything else that is not a security problem belongs in the [bug report form](https://github.com/realiti4/claude-swap/issues/new/choose).

## Backup protection

This fork keeps the original file format until you run `cswap protect`.
Enable it separately for each local store. Keep Windows and WSL stores separate.

- Linux and WSL need libsodium, `/usr/bin/secret-tool` and an unlocked Secret
  Service collection that persists across logins. The key stays in that
  collection. A headless shell or scheduled task may lack access to it.
- Windows uses DPAPI under your Windows account. Keep the backup folder private
  and check its inherited permissions with
  `icacls "$HOME\.claude-swap-backup\credentials"` in PowerShell.

Stop other clients and background jobs first. For existing accounts, make
a portable backup with `cswap export backup.asc --gpg` and verify that
`gpg --decrypt backup.asc` succeeds with output redirected to a private sink
(`/dev/null` in Bash or `$null` in PowerShell). Never display decrypted output.
GnuPG prompts for the passphrase. Restore with
`gpg --decrypt backup.asc | cswap import -`. An ordinary export remains plaintext.

Run `cswap protect` before adding accounts or to migrate existing backups.
If interrupted, keep the store intact and rerun the command before switching
or refreshing. Some files may still be unencrypted until it succeeds.
Keep both hidden `.protection-v1` files. Losing both disables protection for
new writes. Use only this fork with a protected store. Upstream versions
cannot read encrypted files and may overwrite them. Losing your keyring or
Windows profile may make the files unreadable. On Linux, removing the store
leaves the key in Secret Service.

Protection covers credential backups, previous versions and unclaimed recovery
copies. It excludes Claude Code's live credentials, session profiles, config
files and any copies outside the store. Migration cannot erase older snapshots.
Processes running as your user may still access unlocked credentials.
