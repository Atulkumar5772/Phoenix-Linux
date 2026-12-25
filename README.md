<div align="center">

<img src="assets/phoenix-banner.svg" alt="Phoenix-Linux banner" width="100%"/>

<p>
  <a href="https://github.com/Atulkumar5772/Phoenix-Linux/actions/workflows/ci.yml"><img src="https://github.com/Atulkumar5772/Phoenix-Linux/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI status"/></a>
  <a href="https://github.com/Atulkumar5772/Phoenix-Linux/releases/latest"><img src="https://img.shields.io/github/v/release/Atulkumar5772/Phoenix-Linux?style=flat-square" alt="Latest release"/></a>
  <a href="LICENSE"><img src="https://img.shields.io/github/license/Atulkumar5772/Phoenix-Linux?style=flat-square" alt="MIT license"/></a>
  <img src="https://img.shields.io/badge/C%2B%2B-17-00599C?style=flat-square&logo=cplusplus&logoColor=white" alt="C++17"/>
  <img src="https://img.shields.io/badge/platform-Linux%20%7C%20systemd-lightgrey?style=flat-square&logo=linux&logoColor=black" alt="Linux and systemd"/>
</p>

**Real-time file integrity monitoring and self-healing for Linux.**

Phoenix-Linux watches protected directories with `inotify`, keeps a SHA-256 snapshot vault and an HMAC-SHA256 signed baseline, and restores modified, deleted, or permission-changed files automatically. Written in C++17 with OpenSSL and a small systemd unit.

<img src="assets/demo.gif" alt="Phoenix-Linux demo: tamper, self-heal, verify, audit" width="900"/>

`make demo` - tamper, self-heal, verification and audit report in one run.

</div>

## Quick start

Requirements: Linux with inotify, a C++17 compiler, `make`, OpenSSL headers and `pkg-config`. `python3` is used by the tests and demo script.

```bash
# RHEL / Fedora
sudo dnf install -y gcc-c++ make openssl-devel pkgconf-pkg-config python3

# Ubuntu / Debian / WSL 2
sudo apt-get install -y g++ make libssl-dev pkg-config python3

make clean && make
make demo
make test
```

Install the binary, sample config and systemd unit:

```bash
sudo make install
# Add each protected directory to ReadWritePaths= (see docs/CONFIGURATION.md)
sudo systemctl daemon-reload
sudo systemctl enable --now phoenix-linux
```

## Features

- **Real-time inotify watcher** - writes, deletes, moves, permission/ownership changes, symlink swaps and directory removal without polling.
- **Symlink-safe access** - `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)` with a component-wise `openat()+O_NOFOLLOW` fallback for older kernels.
- **HMAC-SHA256 signed baseline** - `.baseline.db`, `.baseline.sha256` and a random 32-byte `.baseline.key`; startup fails closed if the database or key changes.
- **Verified snapshot vault** - pre-restore SHA-256 check (`VAULT TAMPER DETECTED` on mismatch) and atomic restore with a random staging file, `fchown`, `fchmod`, `fsync` and `rename`.
- **Parallel healing with cache** - 2-4 FIFO worker lanes keep same-path events ordered while different paths heal in parallel; a stat-based hash cache skips re-hashing metadata-only events.
- **Hardlink and offline recovery** - periodic reconcile catches external hardlink writes and heals tampering done while stopped, including deleted or replaced directories.
- **Read-only CLI and JSON** - `--status` and `--verify` with optional `--json`; shutdown audit report via `--audit-json <file>` or `phoenix-audit.log`.

## How it works

<p align="center"><img src="docs/images/architecture.png" alt="Phoenix-Linux architecture" width="85%"/></p>

1. **Watch** - `inotify_init1(IN_NONBLOCK | IN_CLOEXEC)` and `poll()` collect events, with a watch on every subdirectory.
2. **Verify** - each event is compared with the signed baseline (hash, mode, owner, link count) instead of reverting on a timer.
3. **Restore** - with `auto_rollback` enabled, the verified snapshot is renamed into place. Moves, deletes, symlink swaps and `IN_Q_OVERFLOW` trigger a full reconcile.

Vault layout and systemd notes: [docs/CONFIGURATION.md](docs/CONFIGURATION.md). Threat model: [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

## CLI and JSON

```bash
./bin/phoenix-linux --dir /tmp/test_protected           # run daemon on one directory
./bin/phoenix-linux --config /etc/phoenix-linux/phoenix.conf --rebaseline
./bin/phoenix-linux --config /etc/phoenix-linux/phoenix.conf --status --json
./bin/phoenix-linux --config /etc/phoenix-linux/phoenix.conf --verify --json
./bin/phoenix-linux --config /etc/phoenix-linux/phoenix.conf --audit-json /var/log/phoenix-audit.json
```

Example `--verify --json` output (clean):

```json
{
  "schema": "phoenix-linux.verify.v1",
  "version": "2.2.0",
  "baseline_status": "ok",
  "entries_checked": 3,
  "clean": true,
  "summary": {
    "hash_mismatches": 0,
    "permission_mismatches": 0,
    "ownership_mismatches": 0,
    "hardlink_mismatches": 0,
    "vault_backup_mismatches": 0
  },
  "mismatches": []
}
```

`--verify` exits `0` when clean and `1` on a mismatch or a corrupt/missing baseline. `--status` and `--verify` are read-only: they never create the vault or heal files. Full flags, exit codes and schemas: [docs/CLI.md](docs/CLI.md).

## Performance

Example run on WSL2 Ubuntu 26.04, g++ 15.2 (`-O2`), Intel Core 5 120U. Numbers vary by hardware:

| Benchmark | Result |
| :--- | :--- |
| SHA-256 throughput (4 MiB x 3) | ~550 MB/s |
| Hash cache warm lookup | ~19 us/op |
| Baseline scan + snapshot (100 files) | ~0.94 s |
| Warm verify (100 files) | ~26,600 files/s |
| HMAC baseline load (100 entries) | ~0.23 ms/load |
| Auto-heal restore latency | ~9 ms/restore |

Run `make bench` to reproduce on your machine. Details: [docs/TESTING.md](docs/TESTING.md).

## Comparison

| | Phoenix-Linux | AIDE | Tripwire | auditd | Wazuh |
| :--- | :---: | :---: | :---: | :---: | :---: |
| Real-time detection | inotify | scan/cron | scan/cron | audit rules | FIM agent |
| Automatic file restore | Yes | No | No | No | Via active response |
| Baseline integrity | HMAC-SHA256 | Hash database | Signed policy DB | No | Manager/agent config |
| Extra services | None (single daemon) | cron + config | Commercial stack | auditd | Manager + agents |

Rough comparison, not a benchmark. Phoenix-Linux is intentionally small: one C++ daemon, no database, no network service.

## Testing and CI

`make test` runs:

- **Unit tests** (`tests/unit_tests.cpp`) - crypto vectors, config parsing, HMAC/key permissions, hardlink/cache, rollback and audit JSON.
- **20 tamper scenarios** (`tests/test_tamper.sh`) - overwrite, chmod, delete, move, symlink swap, `rm -rf`, FIFO, spoofed staging names, offline recovery, vault and baseline tampering.
- **10 Phase 2 tests** (`tests/test_phase2.sh`) - openat2 fallback, worker burst, forged-mtime cache, external hardlink, HMAC forgery, corrupted DB/key and online symlink swap.
- **10 CLI tests** (`tests/test_cli.sh`) - status/verify/JSON, read-only missing vault, mismatch reporting and fail-closed behavior.

Also: `make fuzz`, `make bench`, `make demo`, `make dist`. CI runs ShellCheck, g++/clang++ builds, all suites, fuzz/bench/demo smoke and ASan+UBSan. Details: [docs/TESTING.md](docs/TESTING.md).

## Limitations

- **HMAC key location:** `.baseline.key` lives in `vault_dir` (0700/0600). Root can still read it and re-sign a forged database; use read-only media or KMS/HSM if you need separation from root.
- **Hardlink window:** external hardlink writes do not raise inotify events in the watched tree; they are caught on the next reconcile pass (default 30s).
- **`--verify` scope:** checks baseline-tracked files and vault snapshots only; it does not report untracked files or heal, and needs read access to protected files.
- **New files:** after the first baseline, new files/directories are reported as untracked. Run `--rebaseline` after intentional layout changes.
- **Linux only:** requires inotify; `openat2` is optional with an `openat` fallback. `systemd-analyze verify` may reject the unit in WSL even when valid on a real systemd host.

Full threat model and older-baseline migration notes: [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

## License

MIT License. See [LICENSE](LICENSE). Contributing: [CONTRIBUTING.md](CONTRIBUTING.md). Security reports: [SECURITY.md](SECURITY.md). Changes: [CHANGELOG.md](CHANGELOG.md).

<div align="center">

**Atul Kumar** - CS student at PIET Jaipur, Red Hat intern, Salesforce developer.

[GitHub](https://github.com/Atulkumar5772) · [LinkedIn](https://www.linkedin.com/in/atul-kumar-454b34380/)

</div>
