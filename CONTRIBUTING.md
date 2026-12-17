# Contributing

Rules for changes:

1. New dependencies need a reason. Pin them exactly (`=x.y.z`); every version must be at least 30
   days old (`scripts/crate-age`, checked in CI). Exception: a trusted library whose newer release
   fixes a known vulnerability, after reading the diff. Record it in
   `scripts/crate-age-exceptions.toml` with the advisory IDs.
2. No `unsafe`, no shell. External programs run with fixed argument lists; validate values first.
3. Parse untrusted text (logs, usernames, command lines, web logs) only in unprivileged code.
4. Every detector needs tests, including a case it must not flag.
5. `cargo fmt`, `cargo clippy --all-targets` (no warnings) and `cargo test` must pass.

Security issues go through [SECURITY.md](SECURITY.md), not the issue tracker.

## Building

- Release: `cargo build --release --locked`.
- Static (`--target x86_64-unknown-linux-musl`): needs `musl-tools` and
  `CC_x86_64_unknown_linux_musl=musl-gcc` (AWS-LC is C). `packaging/rebuild.sh` does this in a
  pinned container.
- FIPS: `cargo build --release --locked --features fips`. Needs CMake, make, a C/C++ compiler, Go
  and libclang. Tested on x86_64 glibc (Ubuntu 24.04); static musl FIPS is untested. The binary
  refuses to start unless AWS-LC reports FIPS mode. A distributed FIPS build must include the
  OpenSSL licence and acknowledgement (aws-lc-fips-sys is partly OpenSSL-licensed).

## Tests

- `cargo test` for unit and integration tests.
- `tests/systemd/*.sh` need a systemd user manager (no root).
- `tests/docker/*.sh` run as root in throwaway containers, see `.github/workflows/ci.yml`
  (`pentest-checks.sh` needs `--cap-add SYS_PTRACE`).
