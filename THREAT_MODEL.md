# Threat model

## Scope

pahara watches one Linux machine for intrusion and persistence. It alerts quickly, and on
near-certain signs it saves evidence and isolates the machine or locks it down. It also reports
weaknesses: missing updates, weak settings, exposed ports, old kernels.

## Attackers

| Attacker | Coverage |
|---|---|
| Internet (password guessing, scans, web probes) | Temporary nftables bans of only what the attack used (SSH guessers lose SSH, web probers lose the web ports for an hour, scanners lose all but the web ports), since one address can be many people; IPv6 bans cover the /64. Never banned: private, Tailscale and reserved ranges, addresses that logged in with a key, the never-ban list, current SSH sessions, the machine's own addresses, gateways, DNS, mail and log servers. Only sshd-authenticated journal lines count as SSH failures. Scan bans rely on spoofable source addresses, so a forged scan can block a third party for `autoban.hours`. |
| Local user (stolen key, web app hole) | New logins, suspicious commands, decoy access, new outbound programs, programs running from temp dirs or memory, and forged log lines are all alerts. Nothing a normal user does triggers a response. |
| Root | New keys and accounts, extra uid 0, sudoers, cron/systemd changes, `ld.so.preload`, setuid files, modified system binaries, kernel modules, taint, hidden processes. Alerts leave the machine within seconds. |
| AI agent (prompt injection, a mistake, a malicious tool) | Zero trust, on both profiles. Its ordinary work is logged; reaching for credentials, startup files, root (`sudo`, `su`), pahara or the audit system, or a decoy freezes it (SIGSTOP, nothing killed); deleting outside its workspace alerts. Agents are recognised by program, by package and by the markers they set; a process that leaves the tree keeps the markers unless it clears them, and then is judged like any other process. For a hard boundary, run agents as their own account (`agents.users`): the kernel then keeps them from the owners' files. |
| Someone sharing your IPv4 address (CGNAT, NAT VPS) | Logins are trusted by key, never by address. A remote session is trusted only after an owner's key logged in from it; otherwise it is judged strictly. |
| Root that knows about pahara | Root can stop any process. Mitigations: off-machine log forwarding, the silence alarm (`heartbeat.url`), and an email whenever a pahara service is stopped without the owner's code. |

## Limits

- No defence against code already running as root or in the kernel; pahara aims to report the
  step into that position.
- Hardware and firmware attacks (side channels, Rowhammer, firmware implants) are not visible;
  only the related weaknesses are reported.
- It does not clean up a compromised machine. Rebuild it and rotate every credential it held.
- Agent rules read the commands an agent runs, and the audit system reports reads of watched
  credential files and writes to startup files by any process, the agent's own included. Other
  files read inside the agent's process are not seen; the agent account closes that gap.
- Reverse shells are found by the minute: one that lives less than a minute can be missed (its
  commands are still recorded).
- Command rules that match program names can be evaded by renaming. Decoys, account/key/file
  integrity, outbound program tracking and hidden-process checks don't depend on names.

## Self-protection

- **Collector** (root): gathers and forwards raw records only. No IP networking. Diffs of
  root-only files are computed here so their contents never leave root.
- **Analyzer** (user `pahara`): parses all untrusted text and sends alerts. No capabilities,
  syscall allowlist, Landlock (read system files, write only its own dirs), seccomp (no exec,
  setuid, ptrace, mount, bpf or module loading).
- **Responder** (root): a fixed set of typed requests, accepted only from the analyzer's uid
  (`SO_PEERCRED`), re-checked against root-owned settings, rate-limited. Firewall rules are built
  from parsed addresses only.
- No shell, no listening port, no remote control. Outbound traffic is TLS-only and nothing is
  read back. Lifting a response needs root on the machine.
- Push and webhook alerts carry a summary by default, not details.
- IPC messages are size-capped, strictly parsed and versioned.
- The SMTP password is root-only and passed to the analyzer via `LoadCredential=`.
- Supply chain: pinned dependencies at least 30 days old (exceptions only for security fixes,
  recorded in `scripts/crate-age-exceptions.toml`), cargo-deny and cargo-audit in CI, no
  `unsafe`, fuzzed parsers, reproducible signed releases.
- Decoy locations, thresholds and never-ban lists are per machine.

## Known weak spots

- During isolation, Tailscale and DNS services keep their traffic, and the analyzer may reach DNS
  and the alert ports. Root can get around this, but the alert and evidence are out by then.
- Removing or disabling pahara needs an emailed code (or the recovery code). Against root this is
  an alarm, not a lock: the approval marker in `/run` is writable by root.
- Purge only deletes pahara's own fixed paths, each checked against system paths, symlinks and
  ownership. Decoys are matched by content, inode and ctime before deletion.
- Isolation ends on reboot so the owner can always recover through the provider's panel.
- Root reading a decoy with grep/tar/cp is an alert, not a response, since admins do the same.
  Listing a decoy or a key folder without opening anything is only noted in the digest.
- On a workstation, new listening ports reach the digest, not an immediate email, and UDP ports in
  the range Linux picks at random are ignored, so a backdoor listening there is not reported by
  this check.
- Log flooding can delay alerts. Break-in signs, logins, account and file changes and agent health
  are never pushed to the digest; dropped messages are counted and reported.
- The responder trusts the analyzer's finding. A compromised analyzer could ban up to 60
  addresses a minute (never protected ones), isolate, or lock down. It can't lift a response,
  run programs or read evidence.
- Automatic responses need root-level evidence, so an intruder who stays a normal user is
  reported, not stopped.
- Credential-read watches cover a known list of secret stores (SSH keys, cloud/GitHub/Docker/Kube
  tokens, `.netrc`, GPG keys, browser stores). A secret kept somewhere pahara doesn't know is read
  unseen; the watches follow the inode, so a hardlink or bind mount to a watched file is still
  caught. The audit's own file-integrity, account and outbound checks don't depend on the path.
- Blinding auditd (`auditctl -e 0`/`-D`) stops command and decoy visibility, but the collector
  watches account and key files directly (inotify) and the nightly audit re-checks from scratch,
  so a new uid-0 account, a changed system binary or `ld.so.preload` is still caught.
- The silence alarm (`heartbeat.url`) is what catches a root attacker who stops pahara *and* blocks
  outbound email: without it, that pair is silent. Setting it is strongly advised on a server.
- Recording every command (auditd) costs CPU on busy build machines. `--no-commands` turns it
  off, along with command and decoy detection.

Report weaknesses privately: [SECURITY.md](SECURITY.md).
