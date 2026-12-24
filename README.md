<div align="center">

<!-- HEADER BANNER -->
<img src="assets/phoenix-banner.svg" alt="Phoenix-Linux Banner" width="100%"/>

<p align="center">
  <img src="https://img.shields.io/badge/Language-C%2B%2B17-00599C?style=for-the-badge&logo=c%2B%2B&logoColor=white" />
  <img src="https://img.shields.io/badge/Platform-Red_Hat_Enterprise_Linux-EE0000?style=for-the-badge&logo=redhat&logoColor=white" />
  <img src="https://img.shields.io/badge/Kernel_Subsystem-sys%2Finotify.h-FCC624?style=for-the-badge&logo=linux&logoColor=black" />
  <img src="https://img.shields.io/badge/Cryptography-OpenSSL_SHA--256-38BDF8?style=for-the-badge&logo=openssl&logoColor=white" />
  <img src="https://img.shields.io/badge/Tests-40_Integration_+_Unit_+_Fuzz-10B981?style=for-the-badge" />
  <img src="https://img.shields.io/badge/Service-systemd_daemon-success?style=for-the-badge&logo=systemd&logoColor=white" />
  <img src="https://img.shields.io/badge/License-MIT-yellow?style=for-the-badge" />
</p>

<p align="center">
  <b>Phoenix-Linux (v2.2.0)</b> is a real-time File Integrity Monitoring (FIM) and self-healing daemon written in <b>C++17</b>. It uses the <b>Linux Kernel <code>inotify</code> subsystem</b> and <code>poll()</code> to watch protected files, and restores modified, deleted or permission-changed files from a SHA-256 snapshot vault. The baseline database is signed with HMAC-SHA256 so it can be verified across restarts. Version 2.2 adds read-only <code>--status</code>/<code>--verify</code> commands, JSON output, unit tests, fuzzing, benchmarks, CI and packaging.
</p>

</div>

---

## 🏗️ System Architecture & Subsystems

<div align="center">
  <img src="docs/images/architecture.png" alt="Phoenix-Linux System Architecture" width="95%"/>
</div>

---

## 🔄 Real-Time Threat Interception Lifecycle

<div align="center">
  <img src="docs/images/workflow.png" alt="Phoenix-Linux Real-Time Workflow" width="95%"/>
</div>

---

## 🌟 Core Engineering Capabilities (v2.2.0)

| Capability | Technical Implementation | Benefit |
| :--- | :--- | :--- |
| **Event-Driven Kernel Watcher** | `inotify_init1(IN_NONBLOCK \| IN_CLOEXEC)` + `poll(200ms)` | No polling loops; low idle overhead and quick `SIGINT`/`SIGTERM` exit via `sigaction` |
| **Symlink-Safe File Access** | Single-`fd` `openat2(RESOLVE_BENEATH \| RESOLVE_NO_SYMLINKS \| RESOLVE_NO_MAGICLINKS)` + `fstat()` + OpenSSL `EVP_sha256()` (fallback: component-wise `openat()+O_NOFOLLOW`) | Keeps reads and restores inside the monitored root, rejects intermediate symlink swaps, and does not block on FIFOs or special files |
| **HMAC-SHA256 Signed Baseline** | Disk-persisted `.baseline.db` + `.baseline.sha256` using a random 32-byte `.baseline.key` (`0600`) | Works across restarts, reconciles offline changes on boot, and refuses to start if the DB, signature or key is missing or modified |
| **Worker Lanes + Hash Cache** | 2-4 FIFO worker lanes (same path serialized, different paths in parallel) + stat-based SHA-256 cache (`dev/ino/size/mtime/ctime`) | Burst tampering is healed in parallel without same-file races; metadata-only events do not re-hash unchanged files |
| **Hardlink Tracking + Periodic Reconcile** | Baseline link-count tracking + configurable `reconcile_interval` full scan | Picks up writes through an external hardlink, which never produce an inotify event on the watched directory |
| **Verification-Based Loop Prevention** | Live baseline comparison instead of a blind time window | No self-restore loops, and rapid back-to-back edits are still caught |
| **Vault Snapshot Verification** | Pre-restore SHA-256 check (`verifyBackupIntegrity`) + `0700`/`0600` vault | Refuses to restore a modified snapshot (`VAULT TAMPER DETECTED`) |
| **Atomic Restore** | `O_CREAT \| O_EXCL \| O_NOFOLLOW` random staging file, `fchown`, `fchmod`, `fsync`, `rename` | Keeps SUID/SGID bits (`07777`), avoids symlink races, and recreates deleted subdirectories |
| **Read-Only CLI Modes** | `--status`, `--verify` and `--json` using the same baseline and vault | Useful for cron jobs and scripts without starting a second daemon or changing the vault |
| **JSON Audit Report** | `--audit-json <file>` at daemon shutdown + line-based `phoenix-audit.log` | Rollback counters, cache hit/miss counts and success rate can be collected by monitoring tools |
| **Overflow & Move Handling** | `IN_MOVED_FROM` / `IN_DELETE_SELF` resurrection + `IN_Q_OVERFLOW` full reconcile | Handles `mv` bypasses, `rm -rf` of subdirectories, and warns about untracked/moved-in files |

---

## 🛠️ Prerequisites & Build Instructions

### 1. Install Build Dependencies
- **RHEL / Fedora:**
  ```bash
  sudo dnf install -y gcc-c++ make openssl-devel pkgconf-pkg-config python3
  ```
- **Ubuntu / Debian / WSL 2:**
  ```bash
  sudo apt-get update && sudo apt-get install -y g++ make libssl-dev pkg-config python3
  ```
- **Optional:** `clang++` (used in the CI build matrix), `shellcheck` (script lint), `systemd-analyze` (unit check on a real systemd host).

### 2. Build & Run All Test Suites
```bash
make clean && make
make test
```
`make test` builds the release binary and unit-test binary, then runs:
- **C++ unit tests** (`tests/unit_tests.cpp`): SHA-256 and safe-open vectors, config parsing, HMAC baseline/key permissions, hardlink and hash-cache behavior, rollback engine, JSON audit output.
- **20 security tamper tests** (`tests/test_tamper.sh`): content overwrite, immediate `chmod 777`, `rm` deletion, `mv` rename, symlink swaps, `rm -rf` subdirectory restore, untracked and moved-in files, offline tampering and offline drops, FIFO handling, spoofed `.phoenix_tmp.` names, offline directory-symlink swap, offline root deletion/symlink/regular-file replacement, offline nested directory replaced by a regular file, false-alert check for internal staging files, vault tamper refusal, and corrupted baseline handling.
- **10 Phase 2 integration tests** (`tests/test_phase2.sh`): `openat2` and worker startup, parallel burst restore, hash cache with forged mtime, external hardlink detection via periodic reconcile, HMAC signature forgery rejection, hash-cache stats in the audit summary, modified baseline DB rejection, missing HMAC key handling, online subdirectory symlink-swap healing, and the `openat()+O_NOFOLLOW` fallback path (`PHOENIX_DISABLE_OPENAT2=1`).
- **10 CLI tests** (`tests/test_cli.sh`): help/version/argument checks, read-only missing-vault behavior, JSON status while the daemon runs, custom `--audit-json` output, content/permission/hardlink mismatch reporting, clean verify after restore, and fail-closed status/verify on a corrupted DB or missing key.

### 3. Fuzzing, Benchmarks, Demo & Packaging
```bash
make fuzz                 # deterministic randomized tamper stress test (seed and iterations configurable)
make bench                # SHA-256 throughput, hash cache, verify, HMAC load, self-heal latency
make demo                 # scripted tamper + self-heal + verify + audit JSON demo
make dist                 # source archive -> dist/phoenix-linux-2.2.0.tar.gz
make install              # install binary, config and systemd unit
```
- **Longer fuzz run:** `PHOENIX_FUZZ_SEED=12345 PHOENIX_FUZZ_ITERS=50 make fuzz` covers overwrite, chmod, truncate, delete, symlink replacement, external hardlink writes and nested directory symlink swaps, then checks that `--verify` ends up clean.
- **Sanitizers:** CI builds with AddressSanitizer + UndefinedBehaviorSanitizer and runs the unit tests, integration suites and a fuzz smoke test, collecting reports with `ASAN_OPTIONS=log_path=...` and `UBSAN_OPTIONS=log_path=...`.

---

## 💻 CLI Options, Automation & Configuration

### Daemon Modes
```bash
# Show help and CLI flags
./bin/phoenix-linux --help

# Run with default configuration (config/phoenix.conf)
./bin/phoenix-linux

# Monitor a specific directory directly
./bin/phoenix-linux --dir /tmp/test_protected

# Run with custom config file and custom JSON audit output path
./bin/phoenix-linux --config /etc/phoenix-linux/phoenix.conf --audit-json /var/log/phoenix-audit.json

# Rebuild trusted baseline DB from current disk state
./bin/phoenix-linux --config /etc/phoenix-linux/phoenix.conf --rebaseline
```

### Read-Only Status & Verification (v2.2.0)
```bash
# Human-readable status
./bin/phoenix-linux --config /etc/phoenix-linux/phoenix.conf --status

# JSON status (schema: phoenix-linux.status.v1)
./bin/phoenix-linux --config /etc/phoenix-linux/phoenix.conf --status --json

# One-shot read-only verification (exit 0 = clean, 1 = mismatch or corrupt baseline)
./bin/phoenix-linux --config /etc/phoenix-linux/phoenix.conf --verify

# JSON verification report (schema: phoenix-linux.verify.v1)
./bin/phoenix-linux --config /etc/phoenix-linux/phoenix.conf --verify --json
```
- `--status` and `--verify` do not start inotify, do not create a missing vault directory, and do not modify or heal monitored files. They verify the HMAC baseline and snapshots in place.
- `--json` only works with `--status` or `--verify`, and `--status` and `--verify` cannot be combined.
- `--verify` reports `hash_mismatches`, `permission_mismatches`, `ownership_mismatches`, `hardlink_mismatches` and `vault_backup_mismatches`, including the affected paths.
- `--audit-json <file>` sets the daemon shutdown JSON report path (default `phoenix-audit.json`, schema `phoenix-linux.audit.v1`).

### Exit Codes
- `0`: daemon shut down normally, `--status` saw a non-corrupted baseline, or `--verify` found no mismatches.
- `1`: bad CLI usage/config, startup failure, corrupted baseline/HMAC failure, `--verify` found a mismatch, or another internal error.

### Configuration (`config/phoenix.conf`)
```ini
[general]
vault_dir = .vault
auto_rollback = true
reconcile_interval = 30

[directories]
/tmp/test_protected
```
- `vault_dir`: where `.baseline.db`, `.baseline.sha256`, `.baseline.key`, `.phoenix.lock` and `snapshots/` are kept. It must not overlap with a monitored directory. For systemd use `/var/lib/phoenix-linux/vault` or the default `.vault` under the unit's working directory.
- `auto_rollback`: `true` enables automatic restore; `false` only detects and logs.
- `reconcile_interval`: seconds between full baseline reconciles (default `30`), used to catch writes through external hardlinks.

### Systemd Deployment
```bash
sudo make install
sudo systemctl daemon-reload
sudo systemctl enable --now phoenix-linux
```
> **Note:** `phoenix-linux.service` runs with `ProtectSystem=strict`, `ProtectHome=yes`, syscall filtering, a reduced capability set and `UMask=0077`. Add every monitored directory to `ReadWritePaths=` (for example with `systemctl edit phoenix-linux`), otherwise the read-only mount will block restoring files there. `PrivateTmp=no` is left on so the sample `/tmp` directory can be monitored; switch it to `yes` if you do not monitor `/tmp`.

---

## 🧪 Testing, CI & Benchmarks

### Test Matrix
| Suite | Command | Coverage |
| :--- | :--- | :--- |
| C++ unit tests | `make unit-test` | Crypto vectors, config parsing, HMAC/hardlink/cache, rollback and JSON audit |
| Security tamper suite | `bash tests/test_tamper.sh` | 20 real-time and offline tamper scenarios |
| Phase 2 integration suite | `bash tests/test_phase2.sh` | 10 concurrency, HMAC, openat2/fallback, hardlink and symlink cases |
| CLI integrity suite | `bash tests/test_cli.sh` | 10 status/verify/JSON/audit/fail-closed cases |
| Fuzz stress | `make fuzz` | Deterministic random tamper campaign + clean `--verify` check |
| Benchmark suite | `make bench` | SHA-256 throughput, cache lookup, verify speed, HMAC load and restore latency |

### Continuous Integration (`.github/workflows/ci.yml`)
- **Lint job:** `shellcheck` on all test scripts and `scripts/demo.sh`.
- **Build/test matrix:** release build and unit tests with both `g++` and `clang++`; integration suites, fuzz smoke, benchmark, demo smoke and `make dist` packaging check with `g++`.
- **Sanitizer job:** ASan + UBSan build running unit tests, all integration suites and the fuzz smoke test, failing if any sanitizer report file is written.

---

## 🛡️ Threat Model & Known Limitations

### What Phoenix-Linux Protects Against
- Unauthorized file changes, `chmod`/`chown` tampering, `rm` deletions, `mv` moves, `rm -rf` subdirectory deletions, symlink swaps (including offline directory swaps and replaced roots), FIFO probes, hardlink writes, baseline/signature forgery without the HMAC key, and tampering that happens while the daemon is stopped.

### Honest Limitations
- **Older baselines:** v2.0 vaults used a plain `.baseline.sha256` file and no `.baseline.key`. They are rejected now; run `--rebaseline` once to migrate on purpose.
- **New files and directories:** once a `.baseline.db` exists, new files/directories are only reported as untracked. Use `--rebaseline` after intentional layout changes to add them to the baseline.
- **HMAC key location:** `.baseline.key` lives inside `vault_dir` with `0700`/`0600` permissions. That stops a vault-write attacker who cannot read it, but root can still read the key and re-sign a forged DB. Move the key to read-only media or a KMS/HSM for stronger separation.
- **Hardlink detection window:** writes through an external hardlink do not raise inotify events on the watched tree, so they are caught on the next reconcile pass (`30s` by default). Lower `reconcile_interval` if you need faster detection.
- **`--verify` scope:** it checks baseline-tracked files and vault snapshots, and validates the configured roots. It does not flag untracked files or heal anything. It is read-only by design; use the daemon for alerts and recovery.
- **`--verify` permissions:** it needs read access to the protected files. If a file cannot be opened, it shows up as a mismatch.
- **Fuzzing scope:** `make fuzz` is a seeded randomized integration test, not a coverage-guided libFuzzer harness for the DB parser.
- **Systemd check environment:** `systemd-analyze verify` needs a systemd host with `/run/systemd/` access; WSL may reject it even when the unit file is valid.
- **Linux only:** uses `<sys/inotify.h>`, `openat2` (with an `openat` fallback), and POSIX calls such as `O_NOFOLLOW`, `fchown`, `fchmod` and `flock`.

---

## 📄 License
MIT License. See [`LICENSE`](LICENSE) for the full text.

---

## 👨‍💻 Author

<div align="center">

### Atul Kumar
**Computer Science Student @ PIET Jaipur (2024–2028) • Red Hat Intern • Salesforce Developer**

[![GitHub](https://img.shields.io/badge/GitHub-181717?style=for-the-badge&logo=github&logoColor=white)](https://github.com/Atulkumar5772)
&nbsp;
[![LinkedIn](https://img.shields.io/badge/LinkedIn-0A66C2?style=for-the-badge&logo=linkedin&logoColor=white)](https://www.linkedin.com/in/atul-kumar-454b34380/)

</div>
