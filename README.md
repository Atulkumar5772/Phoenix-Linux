<div align="center">

<!-- 🌟 HEADER BANNER -->
<img src="assets/phoenix-banner.svg" alt="Phoenix-Linux Banner" width="100%"/>

<p align="center">
  <img src="https://img.shields.io/badge/Language-C%2B%2B17-00599C?style=for-the-badge&logo=c%2B%2B&logoColor=white" />
  <img src="https://img.shields.io/badge/Platform-Red_Hat_Enterprise_Linux-EE0000?style=for-the-badge&logo=redhat&logoColor=white" />
  <img src="https://img.shields.io/badge/Kernel_Subsystem-sys%2Finotify.h-FCC624?style=for-the-badge&logo=linux&logoColor=black" />
  <img src="https://img.shields.io/badge/Cryptography-OpenSSL_SHA--256-38BDF8?style=for-the-badge&logo=openssl&logoColor=white" />
  <img src="https://img.shields.io/badge/Tests-16_Security_Cases-10B981?style=for-the-badge" />
  <img src="https://img.shields.io/badge/Service-systemd_daemon-success?style=for-the-badge&logo=systemd&logoColor=white" />
</p>

<p align="center">
  <b>Phoenix-Linux (v2.0.0)</b> is a real-time File Integrity Monitoring (FIM) and autonomous self-healing daemon engineered in <b>Modern C++ (C++17)</b>. Interfacing directly with the <b>Linux Kernel <code>inotify</code> subsystem</b> and <code>poll()</code>, it detects unauthorized file modifications, deletions, moves (<code>mv</code>), symlink swaps, and permission/ownership tampering, restoring verified ground truth from an integrity-checked SHA-256 snapshot vault.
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

## 🌟 Core Engineering Capabilities (v2.0.0)

| Capability | Technical Implementation | Benefit |
| :--- | :--- | :--- |
| **Event-Driven Kernel Watcher** | `inotify_init1(IN_NONBLOCK \| IN_CLOEXEC)` + `poll(200ms)` | No polling loops; low idle overhead and immediate `SIGINT`/`SIGTERM` wake via `sigaction` |
| **Zero-TOCTOU Cryptographic Auditing** | Single-`fd` `open(O_RDONLY \| O_NOFOLLOW \| O_NONBLOCK)` + `fstat()` + OpenSSL `EVP_sha256()` | Detects content tampering, rejects symlinks, and never hangs on FIFOs/special files |
| **Persistent Fail-Closed Baseline** | Disk-persisted `.baseline.db` + `.baseline.sha256` (`0600`) | Survives restarts, reconciles offline tampering on boot, and fails closed if DB is corrupted |
| **Verification-Based Loop Prevention** | Live baseline comparison instead of blind time-window suppression | Prevents self-restore loops without ever dropping rapid back-to-back attacker edits |
| **Vault Backup Verification** | Pre-restore SHA-256 check (`verifyBackupIntegrity`) + `0700`/`0600` vault isolation | Refuses to restore poisoned vault snapshots (`VAULT TAMPER DETECTED`) |
| **Atomic Self-Healing** | `O_CREAT \| O_EXCL \| O_NOFOLLOW` random staging file → `fchown` → `fchmod` → `fsync` → `rename` | Preserves SUID/SGID bits (`07777`), prevents symlink/TOCTOU races, and restores deleted subdirs |
| **Real-Time Structured Audit Log** | Immediate `0600` append-only log (`phoenix-audit.log`) + shutdown summary | Records ISO-8601 UTC events in real time (not just on shutdown) |
| **Overflow & Move Defense** | `IN_MOVED_FROM` / `IN_DELETE_SELF` resurrection + `IN_Q_OVERFLOW` full reconciliation | Blocks `mv` bypasses, `rm -rf` subdir removal, and alerts on untracked/moved-in files |

---

## 🛠️ Prerequisites & Build Instructions

### 1. Install Build Dependencies
- **RHEL / Fedora:**
  ```bash
  sudo dnf install -y gcc-c++ make openssl-devel pkgconf-pkg-config
  ```
- **Ubuntu / Debian / WSL 2:**
  ```bash
  sudo apt-get update && sudo apt-get install -y g++ make libssl-dev pkg-config
  ```

### 2. Build & Run Automated Security Test Suite (16 Tests)
```bash
make clean && make
make test
```
The test suite (`tests/test_tamper.sh`) verifies: content overwrite, immediate `chmod 777`, `rm` deletion, `mv` rename bypass, symlink-swap (`/etc/passwd` & baseline targets), `rm -rf` subdirectory resurrection, untracked file alerts, moved-in directory scanning, offline tamper reconciliation, offline drop rejection, FIFO non-blocking recovery, spoofed `.phoenix_tmp.` filename alerting, offline directory-symlink swap recovery, offline monitored-root deletion recovery, vault tamper refusal, and fail-closed baseline corruption handling.

---

## 💻 CLI Options & Configuration

```bash
# Show help and CLI flags
./bin/phoenix-linux --help

# Run with default configuration (config/phoenix.conf)
./bin/phoenix-linux

# Monitor a specific directory directly
./bin/phoenix-linux --dir /tmp/test_protected

# Run with custom config file
./bin/phoenix-linux --config /etc/phoenix-linux/phoenix.conf

# Rebuild trusted baseline DB from current disk state
./bin/phoenix-linux --config /etc/phoenix-linux/phoenix.conf --rebaseline
```

### Configuration (`config/phoenix.conf`)
```ini
[general]
vault_dir = .vault
auto_rollback = true

[directories]
/tmp/test_protected
```
- `vault_dir`: Path for `.baseline.db`, `.phoenix.lock`, and `snapshots/` (must not overlap with any monitored directory; for `systemd` production deployments use `/var/lib/phoenix-linux/vault`).
- `auto_rollback`: `true` enables automatic self-healing; `false` runs in detection + audit-only mode.

### Systemd Deployment
```bash
sudo make install
sudo systemctl daemon-reload
sudo systemctl enable --now phoenix-linux
```
> **Note:** `phoenix-linux.service` sets `ProtectSystem=full` (which mounts `/etc`, `/usr`, and `/boot` read-only). If you configure Phoenix-Linux to protect and auto-heal files under `/etc`, add `ReadWritePaths=/etc/<your-target>` to the `[Service]` unit override (`systemctl edit phoenix-linux`).

---

## 🛡️ Threat Model & Known Limitations

### What Phoenix-Linux Protects Against
- Unauthorized file modifications, `chmod`/`chown` tampering, `rm` deletions, `mv` moves, `rm -rf` subdirectory deletions, symlink swaps (including offline directory-symlink swaps and missing root recreation), FIFO DoS probes, and offline tampering while the daemon is stopped.

### Honest Limitations
- **Adding New Directories After Initial Bootstrap:** Once `.baseline.db` exists, newly added files or newly added directories are flagged as untracked rather than auto-trusted. Run with `--rebaseline` after intentional configuration changes to snapshot the new paths.
- **Local Root / Vault Access:** `.baseline.sha256` is an integrity checksum co-located in `vault_dir`; an attacker with root access who modifies *both* `.baseline.db` and `.baseline.sha256` (or `snapshots/`) simultaneously can bypass offline verification unless the vault is stored on separate read-only/root-protected storage or signed with an external HSM/key.
- **Hardlinks:** Modifying a monitored file via a hardlink created outside the monitored directory does not emit an `inotify` event on the watched directory; periodic `reconcileAll()` or `mount` boundaries are required to catch external hardlink writes.
- **Linux Kernel Only:** Relies on `<sys/inotify.h>` and POSIX file descriptors (`O_NOFOLLOW`, `fchown`, `fchmod`, `flock`), targeting RHEL / Fedora / Ubuntu / WSL 2.

---

## 📄 License
See [`LICENSE`](LICENSE) for licensing details.

---

## 👨‍💻 Author

<div align="center">

### Atul Kumar
**Computer Science Student @ PIET Jaipur (2024–2028) • Red Hat Intern • Salesforce Developer**

[![GitHub](https://img.shields.io/badge/GitHub-181717?style=for-the-badge&logo=github&logoColor=white)](https://github.com/Atulkumar5772)
&nbsp;
[![LinkedIn](https://img.shields.io/badge/LinkedIn-0A66C2?style=for-the-badge&logo=linkedin&logoColor=white)](https://www.linkedin.com/in/atul-kumar-454b34380/)

</div>
