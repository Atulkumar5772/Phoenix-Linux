# Threat model and limitations

## What Phoenix-Linux protects against

Phoenix-Linux is a host-level file integrity monitor with automatic restore for local files. It detects and heals:

- Unauthorized content changes (writes, truncation, overwrites)
- Permission changes (`chmod`) and ownership changes (`chown`)
- File deletion (`rm`) and moves (`mv` / rename away)
- Directory deletion and moves (`rm -rf`, directory rename)
- Symlink and FIFO swaps, including parent and root directory swaps
- Replaced monitored roots (deleted, file/FIFO, or directory symlink)
- Offline tampering performed while the daemon was stopped, reconciled at startup
- External hardlink writes through baseline link-count tracking, caught on the periodic reconcile pass
- Vault snapshot tampering (pre-restore SHA-256 check) and baseline/signature tampering (HMAC-SHA256)
- Events lost to kernel queue overflow (`IN_Q_OVERFLOW`) via a full reconcile

## Trust boundaries

- **Baseline database and key:** `.baseline.db`, `.baseline.sha256` and `.baseline.key` live in `vault_dir` (0700 dir, 0600 files). The HMAC key is generated from OpenSSL `RAND_bytes()`. An attacker who can write the vault but cannot read the key cannot forge a valid baseline.
- **Root can still read the key:** a root-level attacker can read `.baseline.key`, modify the database and re-sign it. For separation from root, keep the key on read-only media or use a KMS/HSM (not built in).
- **Snapshot vault:** snapshots are stored under `vault_dir/snapshots` (0700/0600). Every restore verifies the snapshot hash against the baseline and refuses a modified snapshot (`VAULT TAMPER DETECTED`).
- **Path traversal and symlinks:** monitored file and vault access uses `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS)` when available, with a component-wise `openat()+O_NOFOLLOW` fallback. Restores use a random staging file (`O_CREAT | O_EXCL | O_NOFOLLOW`), then `fchown`, `fchmod`, `fsync` and `rename`.
- **Single daemon per vault:** an exclusive non-blocking `flock` on `vault_dir/.phoenix.lock` prevents two daemons from using the same vault.

## Known limitations

- **Older baselines:** v2.0 vaults used a plain `.baseline.sha256` file and no `.baseline.key`. They are rejected by v2.2; run `--rebaseline` once to migrate on purpose.
- **New files and directories:** once a `.baseline.db` exists, new files and directories are only reported as untracked. Use `--rebaseline` after intentional layout changes to add them to the baseline.
- **HMAC key location:** `.baseline.key` is co-located in `vault_dir`. That stops a vault-write attacker who cannot read it, but root can read the key and re-sign a forged database. Move the key to read-only media or a KMS/HSM for stronger separation.
- **Hardlink detection window:** writes through an external hardlink do not raise inotify events on the watched tree. They are caught on the next reconcile pass (`reconcile_interval`, default 30 seconds). Lower the interval if you need faster detection.
- **`--verify` scope:** it checks baseline-tracked files and vault snapshots, and validates the configured roots. It does not flag untracked files or heal anything. It is read-only by design; use the daemon for alerts and recovery.
- **`--verify` permissions:** it needs read access to protected files. If a file cannot be opened, it is reported as a mismatch.
- **Fuzzing scope:** `make fuzz` is a seeded randomized integration test, not a coverage-guided libFuzzer harness for the database parser.
- **Systemd check environment:** `systemd-analyze verify` needs a systemd host with `/run/systemd/` access; WSL may reject it even when the unit file is valid.
- **Linux only:** uses `<sys/inotify.h>`, `openat2` (with an `openat` fallback) and POSIX calls such as `O_NOFOLLOW`, `fchown`, `fchmod` and `flock`.

## Non-goals

- Protecting against a kernel-level or root attacker who can disable the daemon or read the vault key
- Network intrusion detection, log aggregation or multi-host management
- Replacing configuration management; deliberate changes still require `--rebaseline`
- Encrypting file contents at rest (snapshots are protected by directory/file permissions, not encryption)
