# Changelog

## v2.2.0 - 2026-12-24

### Added

- HMAC-SHA256 signed baseline DB (`.baseline.db`, `.baseline.sha256`, `.baseline.key`) with fail-closed loading.
- Symlink-safe file access using `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS)` with component-wise `openat()+O_NOFOLLOW` fallback.
- Background rollback worker lanes, stat-based SHA-256 hash cache and periodic hardlink reconcile.
- Offline tamper recovery, including deleted roots, directory symlink swaps and nested directories replaced by files or FIFOs.
- Read-only `--status` and `--verify` modes with `--json` output.
- Shutdown JSON audit report via `--audit-json <file>` (default `phoenix-audit.json`) plus `phoenix-audit.log`.
- C++ unit tests, 20 tamper tests, 10 Phase 2 tests, 10 CLI tests, deterministic fuzz stress test, benchmark suite and demo script.
- CI workflow with ShellCheck, g++/clang++ matrix, ASan+UBSan, packaging check, and Makefile targets `test`, `fuzz`, `bench`, `demo`, `dist`, `install`.
- Documentation split into `docs/CLI.md`, `docs/CONFIGURATION.md`, `docs/TESTING.md`, `docs/THREAT_MODEL.md`, plus `SECURITY.md`, `CONTRIBUTING.md` and `CHANGELOG.md`.
- Demo GIF in `assets/demo.gif`.

### Fixed

- Offline recovery when a protected nested directory is replaced by a regular file or FIFO.
- Parent directory validation during restore now rejects any non-directory parent, not only symlinks.
- Restore metadata order keeps SUID/SGID bits and handles unprivileged `fchown` failures gracefully.

### Changed

- Project license changed to MIT.
- Repository metadata, README structure and release packaging updated for v2.2.0.

## Earlier development

Pre-2.2 commits added the initial inotify watcher, atomic rename rollback, persistent baseline, vault snapshot verification, loop prevention, offline directory-symlink and root-delete recovery, and the first tamper test suites. See the git history for details.
