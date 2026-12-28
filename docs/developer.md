# Developer guide

How pahara is built and what to check when changing it. Read the [manual](manual.md) and the
[threat model](../THREAT_MODEL.md) first. References are `file` → `function`.

## Reading order

1. `src/main.rs`: CLI, every subcommand.
2. `src/sys.rs`: running programs and reading files without a shell.
3. `src/ipc.rs`, `src/watch/collector.rs`: what the collector gathers.
4. `src/watch/detect.rs`: live rules (pure functions, tests alongside).
5. `src/watch/analyzer.rs`: findings to alerts, bans and responses.
6. `src/watch/tiers.rs`, `notify.rs`, `explain.rs`: batching, digest, email, push.
7. `src/respond.rs`: the root responder.
8. `src/sandbox.rs`, `packaging/systemd/*.service`: process isolation.
9. `src/audit/`: scheduled audit.
10. `src/fortify.rs` (`harden`), `decoys.rs`, `setup.rs`, `guard.rs`, `lockdown.rs`.

## Architecture

```
            root, few capabilities              unprivileged user "pahara"
 ┌──────────────────────────────┐   raw text  ┌───────────────────────────────────────┐
 │ collector                    │ ──────────▶ │ analyzer                              │
 │ journal, audit log, package  │ unix socket │ parses untrusted text, rules, tiers,  │
 │ and web logs, docker events, │  (1 MiB cap)│ digest, email, ntfy, webhook, silence │
 │ watched files, /proc, ss,    │             │ alarm. systemd + Landlock + seccomp,  │
 │ nft. No parsing, no IP net.  │             │ cannot exec                           │
 └──────────────────────────────┘             └──────────────┬────────────────────────┘
                                                             │ typed requests (64 KiB cap)
 ┌──────────────────────────────┐   spool    ┌──────────────▼────────────────────────┐
 │ audit (timer, oneshot, root, │ ─────────▶ │ responder (root): ban, unban,         │
 │ read-only): snapshots vs     │ (report)   │ isolate, release, lockdown, evidence, │
 │ baseline, vulns, hardening   │            │ end-session; re-checks every request  │
 └──────────────────────────────┘            └───────────────────────────────────────┘
```

The collector needs root to read the audit log and `/proc` but only forwards bytes (exception: it
diffs root-owned files so their contents stay with root). The analyzer interprets everything with no
privileges. The responder can change the firewall and stop processes but accepts only typed requests
from the analyzer's uid. The audit hands its report to the analyzer so root never reads a mail
server's reply.

The collector tags each audit record with its container and its AI agent (walking `/proc` up from
the process, `agents::Tagger`), remembering recent tags by pid so a child of an exited parent keeps
them. Reads of `/proc/PID/cmdline` and `environ` go through `sys::read_proc_memory` (300 ms, own
thread): a process can back that memory with a stalled FUSE file.

CLI commands that affect a running part go through its socket or the spool.

## Invariants

Check every change against these.

1. Untrusted text is parsed only in the analyzer. Small, deliberate exceptions: the collector's
   diffs of root-owned files, the audit reading package databases.
2. No shell. `sys::run` with fixed args, fixed `PATH`, clean env, timeout and output cap. Values are
   parsed before use (`IpAddr`, pid, unit name).
3. Responses need root-level proof. If `nobody` or `www-data` can trigger it, it's an `Alert`, not
   `High`. Names, `argv[0]`, `comm`, command text and log lines are forgeable; real uid,
   `/proc/PID/exe` and auditd's `euid` are not.
4. Never lock the owner out. Isolation keeps Tailscale (when connected) and listed addresses, falls
   back to lockdown without them, and ends on reboot. Bans skip own, gateway, DNS, alert and
   logged-in addresses. `harden` rolls back unless confirmed.
5. Root never follows a path a user controls: no-follow opens, owner and type checks after open,
   size caps (`sys::read_in_home`, `fsutil`). FIFOs and devices must not block.
6. Everything is bounded: reads, queues, lists, walks. Overflow is counted and reported.
7. Nothing important is lost: alerts persist until sent, always-emailed kinds can't be evicted by
   noise, the silence alarm is only pinged while the pipeline works.
8. Output is safe to show: control characters escaped; push channels get summaries by default.
9. Unknown fields are errors (`deny_unknown_fields`) in settings and messages.
10. Supply chain: no unneeded deps, exact pins, 30-day rule, `#![forbid(unsafe_code)]`, clippy
    deny-all.
11. Outside pahara's own state files, root deletes only through `fsutil::delete`, which refuses
    system paths, symlinks and files root doesn't own.

## Event flows

**SSH brute force → ban.** sshd logs a failure → collector sends `Msg::Journal` → analyzer checks
the line came from a root process (`detect::source`; `logger -t sshd` becomes a `forgery` alert) →
`Find::SshFail` → per-address `Window` → at `autoban.ssh_fails`, `ban` checks `spared` and sends
`Request::Ban` → responder checks the caller (`SO_PEERCRED`), budget (60/min), `never_ban`, then adds
the address to `banned4`/`banned6` with a timeout.

**Decoy read by root.** Setup places decoys and an audit watch per file (`pahara-decoyN`) →
collector forwards SYSCALL/EXECVE/CWD/EOE lines, tagging the container if any (`tag_container`) →
`ExecWatch::feed` assembles the event → root in a terminal gives `Find::High` → `analyzer::respond`
asks for `Isolate`, `Evidence`, optional `EndSession`, then `tiers.urgent` → responder builds the
`pahara_isolate` table; its keeper re-applies it every 30 s.

**Watched file change.** Collector diffs against its snapshot and sends `Msg::FileChanged` (no
diff for secret files) → analyzer's `file` makes a `change` alert, or `High` for `ld.so.preload`
or a new uid 0.

**Audit.** Timer runs `pahara audit` → `audit::run` snapshots lists into `now/`, compares with
`base/`, runs vulns, hardening and extras → critical findings may lock down → report goes to the
analyzer through the spool (`spool::hand_over`); stale hand-offs are sent by the next audit.

## Code map

| File | Purpose |
|---|---|
| `main.rs` | CLI |
| `config.rs` | settings and secrets, `problems()`, `environment()`, `notes()` |
| `sys.rs` | `run`, safe reads, `container_of`, `second_roots`, HTTPS, hashing |
| `fsutil.rs` | atomic writes, `deletable`/`delete` |
| `ipc.rs` | collector → analyzer framing and types |
| `sandbox.rs` | seccomp and Landlock |
| `tls.rs` | AWS-LC as the rustls provider |
| `mail.rs` | SMTP, login check, refusal hints |
| `guard.rs` | emailed removal codes, recovery code, stop alert |
| `owners.rs` | `[[owner]]`: keys from authorized_keys, add/remove |
| `homes.rs` | audit watches on credential and startup files in homes (refresh, map, expected readers) |
| `status.rs` | `status`, `agents` |
| `watch/collector.rs` | log followers, inotify, facts, bounded queue |
| `watch/detect.rs` | live rules |
| `watch/analyzer.rs` | findings → actions, outbound learning, protected hosts |
| `watch/tiers.rs` | batching, limits, digest, queue, ids |
| `watch/explain.rs` | plain-language alert text, severity marks |
| `watch/notify.rs` | ntfy and webhook |
| `watch/spool.rs` | audit/CLI → analyzer hand-off |
| `watch/agents.rs` | agent recognition, tagging, workspaces, `judge` |
| `watch/view.rs` | `alerts` list and single-alert view |
| `respond.rs` | responder: scoped bans, isolation, evidence, end-session, agent freeze |
| `lockdown.rs` | lock/unlock |
| `decoys.rs` | decoy placement and removal |
| `audit/` | runner, break-in signs, vulns, hardening, extras |
| `fortify.rs` | `harden` |
| `setup.rs` | setup (plan → preflight → apply with rollback), remove, purge |
| `migrate.rs` | reads `/etc/server-audit.conf` as data |

Also: `packaging/` (units, packages, install/rebuild/sign scripts), `tests/` (cargo tests, docker
suites, systemd tests, the real-machine script in `tests/vm/`), `fuzz/` (six targets),
`scripts/crate-age`.

## Processes

**Collector** (root). Sources: `journalctl -f` (auth programs, kernel), audit log, package logs,
`autoban.web_logs`, `docker events`. Inotify on a fixed file list; critical files (passwd, shadow,
sudoers, `ld.so.preload`, root's keys) are compared every minute, the rest every 5. Facts every
minute, state every 5 minutes. Lines over 64 KiB are cut; the queue caps at 64 MiB / 20,000 messages
and drops are reported. AF_UNIX and AF_NETLINK only.

**Analyzer** (`pahara`). Accepts only a root peer. Bounded channel of 32 messages. `handle` routes,
`act` turns findings into actions, `tick` sends batches and the digest, retries, pings the silence
alarm, reads the spool. Falls back to the last good config. Secrets via `LoadCredential=`.

**Responder** (root). Socket `root:pahara 0660`, `SO_PEERCRED`. Requests capped at 64 KiB.
Budgets: bans 60/min, evidence 1 per 10 min, end-session 5/min. `Release`/`Unban` only from root.
Isolate, keep and release share one lock.

**Audit** (root, oneshot). Read-only except its state. First run takes the baseline.

## IPC

| Link | Transport | Format | Cap | Peer |
|---|---|---|---|---|
| collector → analyzer | `/run/pahara/collector.sock` | length + JSON `Msg` | 1 MiB | root |
| analyzer → responder | `/run/pahara-responder/responder.sock` | length + JSON `Request`/`Reply` | 64 KiB | `pahara`, root |
| audit/CLI → analyzer | `/var/lib/pahara/watch/spool` | one JSON `Handoff` per file | 8 MiB | root writes |

## Sandboxing

| | Collector | Analyzer | Responder | Audit |
|---|---|---|---|---|
| User | root | pahara | root | root |
| Capabilities | DAC_READ_SEARCH, DAC_OVERRIDE, SYS_PTRACE, NET_ADMIN, AUDIT_READ | none | NET_ADMIN, KILL, SYS_PTRACE, DAC_READ_SEARCH, DAC_OVERRIDE, CHOWN, FOWNER | reduced |
| Network | UNIX, NETLINK | UNIX, INET, INET6 | UNIX, NETLINK | + INET, INET6 |
| Limits | 10% CPU, 80/100 MB | 10% CPU, 80/100 MB | 80/100 MB | none |

All units: `NoNewPrivileges`, `ProtectSystem=strict`, `MemoryDenyWriteExecute`, restricted
namespaces and SUID. In process, seccomp blocks module loading, mount, ptrace, kexec, bpf and uid
changes everywhere, plus `execve` in the analyzer; Landlock limits the analyzer's writes to its own
dirs. `pahara sandbox-selftest` and `tests/systemd/analyzer-sandbox.sh` verify this.

## State on disk

| Path | Owner | |
|---|---|---|
| `/etc/pahara/config.toml` | root:pahara 0640 | settings |
| `/etc/pahara/secrets.toml` | root 0600 | secrets |
| `/etc/pahara/recovery` | root 0600 | recovery code hash |
| `/var/lib/pahara/base/`, `now/` | root | baseline and latest lists (`base/.manifest` has hashes) |
| `/var/lib/pahara/{ISOLATED,LOCKDOWN}` | root | response flags |
| `/var/lib/pahara/evidence/` | root 0700 | evidence |
| `/var/lib/pahara/decoys*` | root | decoy map, hashes and identities, created dirs |
| `/var/lib/pahara/collector/snap/` | root | file snapshots |
| `/var/lib/pahara/watch/` | pahara 0700 | events log, digest, queue, learned state, spool, `agents.log`, `homes.map` |
| `/var/lib/pahara/frozen-agents.json` | root 0600 | frozen agents and their pids |
| `/var/lib/pahara/last-report.txt` | root 0600 | last audit report (`pahara report`) |
| `/etc/audit/rules.d/06-pahara-homes.rules` | root | credential/startup file watches |
| `/var/lib/pahara/harden/` | root | `harden` backups |
| `/run/pahara-authorized` | root | stop/removal approval (10 min) |

## Adding a detection rule

1. Pick the kind: if an ordinary user can cause it, it's `Alert` or `Note`, never `High`.
2. Put it in `detect.rs` (or `analyzer.rs` if it needs state). Rules about a specific program go in
   `PROGRAM_RULES` so they match the program that ran, not text inside another command.
3. Test a line it must catch, one it must not, and a forged variant.
4. Choose a category from `tiers::CATEGORIES`. `ALWAYS` categories are never rate-limited, so don't
   put floodable kinds there.
5. Add plain wording in `explain.rs` if the default for the category doesn't fit.
6. New sources must be forwarded raw and bounded by the collector, and covered by fuzzing.

Current `High` triggers: decoy read with euid 0 in a terminal (not by a folder-walking tool), a
`HIGH_TOOLS` executable with euid 0, `ld.so.preload` gaining content, a new uid 0.

## Alerts

- `tiers::alert`: escape → exact repeat within an hour? digest → acked? digest → over `per_day`?
  digest → else queue with an id.
- Queue (max 1,000) persists in `queue.json`; noisy kinds are evicted first.
- Batches after 15 s (10 min under load); `render_alerts` groups by `explain::Plain::key`.
- `urgent()`: break-in signs, sent immediately.
- Digest from `digest.jsonl` at `digest_hour`.
- The silence alarm is pinged only when mail and all channels are healthy.
- `notify.rs`: per-channel disk queue, backoff, HMAC-signed webhooks, ASCII-only headers, HTTPS only.

## Response details

Isolation (`isolate_rules`, table `inet pahara_isolate`, default drop): loopback; SSH ports on
`tailscale0`; WireGuard UDP 41641; established traffic; essential ICMP and DHCP; SSH from
`isolate_allow_ssh_from`; outbound for tailscaled, the resolver and syslog by cgroup, and for the
analyzer's uid to DNS and the alert ports only. Forwarding dropped. Tailscale counts only when
`tailscale status --json` reports `Running`. The keeper re-applies every 30 s, honours
`isolate_max_hours`, and lifts isolation flagged before the last boot.

Freeze (`freeze`): only with `agents.freeze`; the responder checks the target is an agent itself
(its exe, an agent marker, or an `agents.users` account), never trusting the request, then SIGSTOPs
the tree twice through pidfds, skipping SSH, Tailscale and pahara, and records it in
`frozen-agents.json` for `agents resume|kill`.

Bans (`ban_table`): one set pair per scope (`banned`, `sshban`, `webban`) and an `sshports` set
refreshed without dropping bans. SSH bans stop the SSH ports, web bans the web ports
(`autoban.web_hours`), full bans everything but the web ports.

Lockdown never touches SSH, Tailscale or pahara (`kept_unit`, `kept_program`); pattern matches are
checked through a pidfd before killing. Evidence: `ps`, `ss`, `who`, `last`, and the suspect binary
(≤ 256 MiB). End-session requires the same executable and a `session-N.scope` cgroup.

## Audit details

Each check writes a sorted list compared with the baseline; a hand-edited or missing list is a
finding. Levels: `crit` (acts), `review`, `warn`. Every run emails its result. The setuid walk is
no-follow, single-device and capped; trivy runs without root on exported images.

## Removal

`guard::confirm` emails an 8-digit code (or takes the recovery code) before `purge` or
`setup --remove`; package scripts refuse removal unless `pahara authorized`. `setup::purge` keeps
records in `/root/pahara-records-*`, optionally backs up, removes everything through
`fsutil::delete` and checks for leftovers. `ExecStopPost=+pahara stopped %n` emails on an
unapproved stop.

## Crypto

AWS-LC through rustls for mail and HTTPS; no ring or OpenSSL. `--features fips` uses the FIPS 140-3
module and refuses to start outside FIPS mode.

## Supply chain

Exact pins, 30-day rule on both lock files (`scripts/crate-age`), cargo-deny (all features) and
cargo-audit. `idna_adapter = 1.0.0` refuses non-ASCII hostnames to avoid pulling in ICU. Releases are
reproducible, static and signed outside CI; see [RELEASING.md](../RELEASING.md).

## Testing

| | Command |
|---|---|
| Unit/integration | `cargo test` |
| Lint | `cargo fmt --check`, `cargo clippy --all-targets` |
| Root-level | `tests/docker/*-checks.sh` in throwaway containers (flags in `ci.yml`) |
| systemd | `tests/systemd/*.sh` |
| Fuzz | `cargo +nightly fuzz run <target>` in `fuzz/` |
| Dependencies | `scripts/crate-age`, `cargo deny check`, `cargo audit` |
| Real machine | `sudo bash tests/vm/beta-checks.sh pahara.deb` |
| Replay | `pahara replay --audit audit.log --journal journal.json [--profile P] [--config F]`: what each profile would email, offline |

## Known limits

- Root or kernel attackers control what pahara sees; mitigations are early reporting, off-machine
  logs and the silence alarm.
- A compromised analyzer can request bans (never protected addresses), isolation or lockdown, but
  can't lift them.
- Isolation exceptions match systemd cgroups; root could abuse them.
- Name-based command rules can be evaded by renaming.
- The `_COMM` check for setuid-tool log lines can be raced (alerts only).
- A short-lived process in a container whose parent has also exited is reported as the host's.
- Only Ubuntu 24.04 is tested.
