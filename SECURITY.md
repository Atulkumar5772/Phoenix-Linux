# Security policy

## Supported versions

| Version | Supported |
| :--- | :---: |
| 2.2.x | Yes |
| < 2.2 | No |

## Reporting a vulnerability

Please do not open a public issue for an exploitable bug. Email **atulchoudhary181005@gmail.com** with:

- a short description of the issue and its impact,
- steps or a minimal reproducer (config, commands, logs if safe to share),
- the version/commit you tested and your Linux kernel/distribution.

This is a personal project maintained on a best-effort basis; expect an initial reply when possible, not a fixed SLA. If the report is valid, a fix and credit will be coordinated before public disclosure.

## Scope notes

- The HMAC key (`.baseline.key`) lives inside `vault_dir` by design. A root-level attacker who can read the key can re-sign a forged baseline; that is a documented limitation, not an unknown vulnerability. See [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).
- `--verify` is read-only and only checks baseline-tracked files and snapshots.
- Reports about missing features (for example "does not detect untracked files") are still welcome as issues, but please check the limitations first.

## Hardening checklist for deployments

- Keep `vault_dir` on local storage with `0700`/`0600` permissions and do not put it inside a monitored directory.
- Add every monitored directory to `ReadWritePaths=` in the systemd unit when using `ProtectSystem=strict`.
- Back up `.baseline.key` separately from `.baseline.db` if you need to survive vault loss; never expose the vault publicly.
- Run the daemon as root only when it must restore files owned by other users; otherwise limit its permissions.
