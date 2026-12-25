# Testing, benchmarks and CI

## Test suites

| Suite | Command | What it covers |
| :--- | :--- | :--- |
| C++ unit tests | `make unit-test` | SHA-256 and safe-open vectors, config parsing, HMAC baseline/key permissions, hardlink and cache behavior, rollback engine, JSON audit output |
| Security tamper suite | `bash tests/test_tamper.sh` | 20 real-time and offline tamper scenarios |
| Phase 2 integration suite | `bash tests/test_phase2.sh` | 10 concurrency, HMAC, openat2/fallback, hardlink and symlink cases |
| CLI integrity suite | `bash tests/test_cli.sh` | 10 status/verify/JSON/audit/fail-closed cases |
| Fuzz stress | `make fuzz` | Deterministic random tamper campaign, ending with a clean `--verify` |
| Benchmark | `make bench` | SHA-256 throughput, hash cache, baseline scan, verify speed, HMAC load, restore latency |
| Demo | `make demo` | Baseline, live tamper, self-heal, verify and audit JSON in one run |

`make test` builds the release binary and unit-test binary, then runs the unit tests plus all three integration suites.

### Tamper suite (20 tests)

Content overwrite, immediate `chmod 777`, `rm` deletion, `mv` rename, symlink swaps, `rm -rf` subdirectory restore, untracked and moved-in files, offline tampering and offline drops, FIFO handling, spoofed `.phoenix_tmp.` names, offline directory-symlink swap, offline root deletion/symlink/regular-file replacement, offline nested directory replaced by a regular file, false-alert check for internal staging files, vault tamper refusal, and corrupted baseline handling.

### Phase 2 suite (10 tests)

`openat2` and worker startup, parallel burst restore, hash cache with forged mtime, external hardlink detection via periodic reconcile, HMAC signature forgery rejection, hash-cache stats in the audit summary, modified baseline DB rejection, missing HMAC key handling, online subdirectory symlink-swap healing, and the `openat()+O_NOFOLLOW` fallback (`PHOENIX_DISABLE_OPENAT2=1`).

### CLI suite (10 tests)

Help/version/argument checks, read-only missing-vault behavior, JSON status while the daemon runs, custom `--audit-json` output, content/permission/hardlink mismatch reporting, clean verify after restore, and fail-closed status/verify on a corrupted DB or missing key.

## Fuzzing

```bash
make fuzz
PHOENIX_FUZZ_SEED=12345 PHOENIX_FUZZ_ITERS=50 make fuzz
```

The fuzzer is a seeded randomized integration test, not a coverage-guided libFuzzer harness. It mixes overwrite, chmod, truncate, delete, symlink replacement, external hardlink writes and nested directory symlink swaps, then checks that `--verify` ends up clean.

## Benchmarks

`make bench` builds `bin/phoenix-benchmark` and reports:

- SHA-256 throughput (4 MiB x 3)
- Hash cache warm lookup (2000 ops)
- Baseline scan + snapshot (100 files)
- Cold and warm verify speed (100 files)
- HMAC baseline load (100 entries, 20 runs)
- Auto-heal restore latency (20 runs)

Example run in this repository (WSL2 Ubuntu 26.04, g++ 15.2, `-O2`, Intel Core 5 120U):

| Benchmark | Result |
| :--- | :--- |
| SHA-256 throughput (4 MiB x 3) | 551.81 MB/s (21.75 ms total) |
| Hash cache warm lookup (2000 ops) | 18.89 us/op |
| Baseline scan + snapshot (100 files) | 943.60 ms |
| Verify cold (100 files) | 5.61 ms (17,813.70 files/s) |
| Verify warm (100 files) | 3.76 ms (26,617.19 files/s) |
| HMAC baseline load (100 entries) | 0.23 ms/load |
| Auto-heal restore latency (20 runs) | 8.96 ms/restore |

These numbers depend on CPU, filesystem and WSL version. Run `make bench` on your own system before quoting them.

## Continuous integration

`.github/workflows/ci.yml` has three jobs:

- **Lint:** `shellcheck tests/*.sh scripts/demo.sh`.
- **Build and test matrix:** release build and unit tests with both `g++` and `clang++`; the `g++` leg also runs `make test`, fuzz smoke (`PHOENIX_FUZZ_ITERS=12`), benchmark, demo smoke and `make dist`.
- **Sanitizers:** AddressSanitizer + UndefinedBehaviorSanitizer build running unit tests, all integration suites and a fuzz smoke. `ASAN_OPTIONS=log_path=...` and `UBSAN_OPTIONS=log_path=...` collect reports, and the job fails if any report file is written.

Local sanitizer build example:

```bash
make clean
make CXXFLAGS="-std=c++17 -Wall -Wextra -O1 -g -Iinclude -fstack-protector-strong -fPIE -fsanitize=address,undefined -fno-omit-frame-pointer" \
     LDFLAGS="-pie -Wl,-z,relro,-z,now -pthread -fsanitize=address,undefined -lssl -lcrypto"
```

## Packaging and install checks

```bash
make dist                 # dist/phoenix-linux-2.2.0.tar.gz
make install DESTDIR=/tmp/phx-root
make uninstall DESTDIR=/tmp/phx-root
```

`make dist` excludes `.git`, `build`, `bin`, `dist`, `.vault`, audit reports, test directories and object/log files.
