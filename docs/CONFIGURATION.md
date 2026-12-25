# Configuration and deployment

## Config file

Default path: `config/phoenix.conf`. The parser is intentionally small: `#` starts a comment, `[section]` selects a section, and `key = value` lines are read from `[general]`. Every non-empty, non-comment line in `[directories]` is treated as a monitored directory.

```ini
[general]
vault_dir = .vault
auto_rollback = true
reconcile_interval = 30

[directories]
/tmp/test_protected
```

| Key | Default | Notes |
| :--- | :--- | :--- |
| `vault_dir` | `.vault` | Where the baseline, key, lock and snapshots are stored. It must not overlap (be inside or contain) a monitored directory. Relative paths are resolved from the daemon working directory. |
| `auto_rollback` | `true` | `true` or `1` enables automatic restore. Anything else only detects and logs. |
| `reconcile_interval` | `30` | Seconds between full reconcile scans for hardlink writes. Valid range: `1` to `86400`; invalid values keep the default. |

`--dir <path>` overrides `[directories]` for that run, while `vault_dir`, `auto_rollback` and `reconcile_interval` still come from the config file.

## Vault layout

`vault_dir` is created with mode `0700` (only when running the daemon; read-only CLI modes do not create it):

```text
vault_dir/
  .baseline.db          # tracked file metadata + SHA-256 hashes (0600)
  .baseline.sha256      # HMAC-SHA256 signature of .baseline.db (0600)
  .baseline.key         # random 32-byte HMAC key (0600)
  .phoenix.lock         # exclusive flock so only one daemon uses the vault (0600)
  snapshots/            # protected copies of file content (0700 dirs, 0600 files)
```

- Snapshot files are verified against the baseline SHA-256 before any restore. A modified or missing snapshot is refused with `VAULT TAMPER DETECTED`.
- If `.baseline.db`, `.baseline.sha256` or `.baseline.key` is missing or modified, startup fails closed. Use `--rebaseline` only after checking why the vault changed.
- `.baseline.key` lives in the vault. It protects against a vault-write attacker who cannot read the key, but root can still read it. See [THREAT_MODEL.md](THREAT_MODEL.md).

## Baselines and new files

- The first run with no baseline creates the baseline from the current directory contents and snapshots.
- On later runs, existing tracked files are verified and reconciled. New files and directories are reported as untracked; they are not added automatically.
- After an intentional layout change, update the baseline on purpose:

```bash
./bin/phoenix-linux --config /etc/phoenix-linux/phoenix.conf --rebaseline
```

- v2.0 vaults used a plain `.baseline.sha256` file and no `.baseline.key`. They are rejected by v2.2; run `--rebaseline` once to migrate.

## Systemd deployment

`make install` installs:

- `/usr/local/bin/phoenix-linux`
- `/etc/phoenix-linux/phoenix.conf`
- `/etc/systemd/system/phoenix-linux.service`

Example production config:

```ini
[general]
vault_dir = /var/lib/phoenix-linux/vault
auto_rollback = true
reconcile_interval = 30

[directories]
/etc/myapp
/srv/myapp
```

Then:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now phoenix-linux
```

The unit runs as root with `ProtectSystem=strict`, `ProtectHome=yes`, `NoNewPrivileges=yes`, `RestrictAddressFamilies=AF_UNIX`, `SystemCallFilter=@system-service`, a reduced capability set and `UMask=0077`. Because the filesystem is read-only under `ProtectSystem=strict`, add every protected directory to `ReadWritePaths=` in the unit (for example with `sudo systemctl edit phoenix-linux`), otherwise restores will fail with a permission error.

`PrivateTmp=no` is kept so the example `/tmp/test_protected` directory can be monitored. Set it to `yes` if you do not monitor anything under `/tmp`.

`systemd-analyze verify phoenix-linux.service` needs a real systemd host with `/run/systemd/` access; WSL may reject the unit even when it is valid on a normal system.

## Environment variables

| Variable | Used by | Effect |
| :--- | :--- | :--- |
| `PHOENIX_DISABLE_OPENAT2=1` | daemon/tests | Forces the component-wise `openat()+O_NOFOLLOW` fallback |
| `PHOENIX_BIN` | test scripts | Overrides the binary path (default `./bin/phoenix-linux`) |
| `PHOENIX_FUZZ_SEED` | fuzz test | Changes the deterministic fuzz seed (default `20261224`) |
| `PHOENIX_FUZZ_ITERS` | fuzz test | Number of randomized operations (default `20`) |

See [CLI.md](CLI.md) and [TESTING.md](TESTING.md) for the remaining reference material.
