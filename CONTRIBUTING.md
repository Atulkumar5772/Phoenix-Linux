# Contributing

Thanks for taking a look at Phoenix-Linux. Issues, test cases and small focused pull requests are welcome.

## Development setup

```bash
# RHEL / Fedora
sudo dnf install -y gcc-c++ make openssl-devel pkgconf-pkg-config python3 shellcheck

# Ubuntu / Debian / WSL 2
sudo apt-get install -y g++ make libssl-dev pkg-config python3 shellcheck

make clean && make
make test
```

Useful targets:

```bash
make unit-test    # C++ unit tests
make fuzz         # randomized tamper stress test
make bench        # benchmark suite
make demo         # end-to-end demo
make dist         # source archive in dist/
```

## Guidelines

- Keep C++17 and compile cleanly with `-Wall -Wextra` (zero warnings).
- Avoid new runtime dependencies beyond OpenSSL, POSIX/Linux APIs and the standard library.
- Keep shell scripts POSIX-ish/bash and run `shellcheck tests/*.sh scripts/demo.sh` before opening a PR.
- Add or update tests for behavior changes; existing log strings are asserted by the shell tests, so change both together if needed.
- Do not commit build artifacts (`bin/`, `build/`, `dist/`, `.vault/`, audit reports, logs).
- Keep changes focused; describe the problem, the approach and how you tested it in the PR.

## Security issues

Do not open public issues for exploitable bugs. Follow [SECURITY.md](SECURITY.md).

## License

By contributing, you agree that your contributions are licensed under the MIT License (see [LICENSE](LICENSE)).
