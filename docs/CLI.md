# CLI reference

## Usage

```text
./bin/phoenix-linux [OPTIONS]
```

| Option | Description |
| :--- | :--- |
| `-c, --config <file>` | Config file path (default: `config/phoenix.conf`). If this flag is given and the file cannot be loaded, startup fails. |
| `-d, --dir <path>` | Monitor one directory and ignore the `[directories]` list from the config. |
| `--rebaseline` | Discard the existing baseline DB and re-snapshot the current files. Cannot be combined with `--status` or `--verify`. |
| `--audit-json <file>` | Path for the shutdown audit JSON (default: `phoenix-audit.json`). |
| `--status` | Print vault/baseline/daemon status and exit without starting the watcher. |
| `--verify` | Run one-shot read-only integrity and snapshot checks and exit. |
| `--json` | JSON output for `--status` or `--verify` only. |
| `-h, --help` | Show help. |
| `-v, --version` | Show version. |

Rules enforced by the CLI:

- `--status` and `--verify` cannot be used together.
- `--json` is rejected unless `--status` or `--verify` is also present.
- `--rebaseline` is rejected with `--status` or `--verify`.
- `--status` and `--verify` never create a missing vault directory and never modify monitored files.

## Daemon mode

```bash
./bin/phoenix-linux --config /etc/phoenix-linux/phoenix.conf
./bin/phoenix-linux --dir /tmp/test_protected
./bin/phoenix-linux --config /etc/phoenix-linux/phoenix.conf --audit-json /var/log/phoenix-audit.json
```

At shutdown (`SIGINT`/`SIGTERM`) the daemon drains workers, prints an audit summary, writes `phoenix-audit.log` in the current working directory, and writes the JSON audit report to `--audit-json` (or `phoenix-audit.json`).

## Read-only status

```bash
./bin/phoenix-linux --config /etc/phoenix-linux/phoenix.conf --status
./bin/phoenix-linux --config /etc/phoenix-linux/phoenix.conf --status --json
```

Exit code is `1` when the baseline is corrupted, otherwise `0`.

JSON schema: `phoenix-linux.status.v1`

| Field | Type | Meaning |
| :--- | :--- | :--- |
| `schema` | string | `phoenix-linux.status.v1` |
| `version` | string | Daemon version (`2.2.0`) |
| `generated_at` | string | UTC timestamp |
| `config_file` | string | Config file path used |
| `vault_dir` | string | Absolute vault directory |
| `baseline_status` | string | `not_found`, `ok` or `corrupted` |
| `hmac_verified` | bool | `true` only when the baseline loaded and HMAC verified |
| `hmac_key_present` | bool | Whether `vault_dir/.baseline.key` exists |
| `baseline_entries` | number | Number of tracked files |
| `snapshots` | number | Files present under `vault_dir/snapshots` |
| `daemon_running` | bool | Whether the vault lock is currently held |
| `openat2_available` | bool | Whether `openat2` is available on this kernel |
| `auto_rollback` | bool | Config value |
| `reconcile_interval_seconds` | number | Config value |
| `monitored_directories` | array | Normalized monitored roots |

## Read-only verification

```bash
./bin/phoenix-linux --config /etc/phoenix-linux/phoenix.conf --verify
./bin/phoenix-linux --config /etc/phoenix-linux/phoenix.conf --verify --json
```

Exit code is `0` only when the baseline is valid, monitored roots are valid, and all tracked files plus vault snapshots match. Otherwise it exits `1`.

JSON schema: `phoenix-linux.verify.v1`

| Field | Type | Meaning |
| :--- | :--- | :--- |
| `schema` | string | `phoenix-linux.verify.v1` |
| `version` | string | Daemon version |
| `generated_at` | string | UTC timestamp |
| `config_file` | string | Config file path used |
| `vault_dir` | string | Absolute vault directory |
| `openat2_available` | bool | Whether `openat2` is available |
| `baseline_status` | string | `ok`, `not_found` or `corrupted` |
| `monitored_roots_valid` | bool | Present on successful baseline load; `false` if a root overlaps the vault or cannot be validated |
| `entries_checked` | number | Tracked files checked (`0` if baseline load failed) |
| `clean` | bool | Overall result |
| `error` | string | Present when baseline load failed |
| `summary` | object | Counts: `hash_mismatches`, `permission_mismatches`, `ownership_mismatches`, `hardlink_mismatches`, `vault_backup_mismatches` |
| `mismatches` | array | One object per affected path |

Each mismatch object:

```json
{
  "path": "/protected/app.conf",
  "hash": true,
  "permission": false,
  "ownership": false,
  "hardlink": false,
  "vault_backup": false
}
```

Human-readable output prints `[MISMATCH] <path> (hash,permission,...)` for each affected file.

## Audit report

JSON schema: `phoenix-linux.audit.v1`

| Field | Type | Meaning |
| :--- | :--- | :--- |
| `schema` | string | `phoenix-linux.audit.v1` |
| `generated_at` | string | UTC timestamp |
| `auto_rollback` | bool | Whether automatic restore was enabled |
| `events.total` | number | Total processed events |
| `events.content_rollbacks` | number | Content restores |
| `events.permission_rollbacks` | number | Permission restores |
| `events.ownership_rollbacks` | number | Ownership restores |
| `events.deletion_rollbacks` | number | Deleted-file restores |
| `events.hardlink_rollbacks` | number | Hardlink-count restores |
| `events.untracked_alerts` | number | Untracked file alerts |
| `events.failed_rollbacks` | number | Failed restore attempts |
| `hash_cache.hits` | number | Hash cache hits |
| `hash_cache.misses` | number | Hash cache misses |
| `total_attacks_neutralized` | number | Sum of successful rollback counters |
| `defense_success_rate` | number | Percentage `0.0` to `100.0` (`100.0` when there were no attempts) |

The text report (`phoenix-audit.log`) is appended in the daemon working directory (mode `0600`). The JSON report is written via a temp file and rename.

## Exit codes

| Code | Meaning |
| :--- | :--- |
| `0` | Daemon shut down normally, `--status` saw a non-corrupted baseline, or `--verify` found no mismatches |
| `1` | Bad CLI usage, explicit config load failure, startup failure, corrupted baseline or HMAC failure, verification mismatch, or another internal error |

See also: [CONFIGURATION.md](CONFIGURATION.md), [THREAT_MODEL.md](THREAT_MODEL.md).
