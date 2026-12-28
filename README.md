# pahara

pahara (পাহারা, Bangla for "keeping watch") is a security monitor for a single Linux machine:
a VPS, a home server or a laptop. One binary, no central server, no dashboard.

Two profiles: `server` for a quiet production machine, where anything unusual matters, and
`workstation` for a machine people work on (a laptop, a dev box), where the owners' own work is
quieter but break-in signs are not.

- Live watch: logins, new accounts and SSH keys, sudo, firewall changes, new listening ports,
  kernel modules, USB storage, attack tools, and decoy files planted as traps.
- Nightly audit: missing security updates, rootkit signs, a hardening score with fixes,
  Docker exposure, certificates, backups.
- Email alerts: urgent ones right away, the rest in a daily digest, plus the audit result.
- Automatic response on signs only an intruder with root leaves: network isolation (your SSH
  and Tailscale access stay up), evidence collection, an immediate email.
- AI agents (Claude Code, Codex, Gemini CLI...) under zero trust: they work freely in their
  folder, and are frozen if they reach for credentials, startup files, root or pahara.
- Temporary bans for password guessers and scanners, never for your own addresses.
- `pahara harden` for new machines: firewall, key-only SSH, fail2ban, automatic updates, with
  an automatic rollback if you lose access.

**Status:** beta. Not yet recommended for production.

## Compared to other tools

pahara is for one to a few machines looked after by one person. For other needs, a different tool
fits better:

| Tool | Use it instead when you need |
|---|---|
| Wazuh, OSSEC | many machines, a central console, log search, compliance reports |
| CrowdSec | shared IP reputation and blocking at the web or proxy layer |
| fail2ban | only SSH/web brute-force bans (pahara defers to it when installed) |
| Lynis | a detailed one-off hardening or compliance audit |
| AIDE, Tripwire | integrity checking of the whole filesystem |
| rkhunter, chkrootkit | a standalone rootkit scan |
| Falco | container and Kubernetes runtime rules (eBPF) |
| osquery | SQL queries over machine state across a fleet |
| Commercial EDR | managed detection and response, kernel-level visibility, support |

What pahara doesn't do: no multi-machine view or central console, no compliance reporting, no
kernel-level (eBPF) visibility (it uses auditd), no shared threat intelligence, file integrity only
for a fixed set of critical files, no Kubernetes awareness, Linux only.

## Design

- Three processes: a root collector that only gathers facts, an unprivileged analyzer
  (Landlock + seccomp) that parses all untrusted input, and a root responder with a fixed set
  of actions that re-checks every request.
- Only root-level evidence triggers a response; nothing an ordinary user does can.
- No shell calls, no listening port, no remote control, no `unsafe`.
- Decoy locations are random per machine.
- Pinned dependencies, each at least 30 days old; cargo-deny and cargo-audit in CI; fuzzed
  parsers; reproducible builds, signed outside CI; optional FIPS 140-3 build.
- Removing or disabling it requires a code sent to the alert email.

It cannot stop an attacker who already has root from killing it or deleting it, and command-line
matching can be evaded. See the [threat model](THREAT_MODEL.md) for the full list.

## Quick start

```
sudo apt install ./pahara_<version>_amd64.deb auditd nftables
sudo pahara setup
sudo pahara status
```

Releases are signed with the SSH key `SHA256:hnGYY3gq5xBwpqigH2TO5GWpxxnqKRz3Gr9ekjZ4ajA`;
[SECURITY.md](SECURITY.md#verifying-a-release) shows how to check one. See the
[manual](docs/manual.md) for everything else.

## Docs

- [Manual](docs/manual.md)
- [Developer guide](docs/developer.md)
- [Threat model](THREAT_MODEL.md)
- [Security](SECURITY.md) · [Contributing](CONTRIBUTING.md) · [Releasing](RELEASING.md)

## Building

```
cargo build --release --locked   # toolchain pinned in rust-toolchain.toml
cargo test
scripts/crate-age                # every crate at least 30 days old
```

Static and FIPS builds: see [CONTRIBUTING.md](CONTRIBUTING.md).

## License

Apache-2.0
