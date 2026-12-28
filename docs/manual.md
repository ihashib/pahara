# pahara manual

[Overview](#overview) · [Requirements](#requirements) · [Install](#install) · [Setup](#setup) ·
[Hardening](#hardening-a-new-machine) · [Emails](#emails) · [Push and webhooks](#push-and-webhooks) ·
[Automatic response](#automatic-response) · [Audit](#audit) · [Bans](#bans) · [Locked out](#locked-out) ·
[Commands](#commands) · [Settings](#settings) · [Files](#files) · [Resources](#resource-use) ·
[Troubleshooting](#troubleshooting) · [Uninstall](#uninstall)

## Overview

- **Live watch**: three services (collector, analyzer, responder) that read the system journal,
  the audit log, watched files and system state, and alert within seconds.
- **Audit**: runs on a schedule (daily at 01:00 by default), compares the machine with its
  baseline and emails the result.

Only signs that need root to cause trigger an automatic response. Everything else is an alert.

## Requirements

- An SMTP account that can send (Gmail with an app password, Outlook, Zoho, any SMTP server).
  A separate send-only account is best.
- `auditd` (program starts, decoy reads) and `nftables` (bans, isolation).
- A way in that survives isolation: Tailscale, or a fixed address in
  `response.isolate_allow_ssh_from`. Know where your provider's web console is.
- Optional: a silence alarm (e.g. healthchecks.io), ntfy or a webhook, a syslog server.

x86_64 only for now. Tested on Ubuntu 24.04 (systemd 255). Debian 12/13 should work. Known gaps
elsewhere: on Fedora/RHEL firewalld logs and dnf5 aren't read; RHEL 8 lacks `LoadCredential`;
on Arch auditd isn't enabled by default and setuid checks only know dpkg/rpm.

## Install

Debian / Ubuntu:

```
sudo apt install ./pahara_<version>_amd64.deb auditd nftables
sudo pahara setup
```

Fedora / RHEL: install the `.rpm` with `dnf`.

Other distros (Arch too, until there is an AUR package), with the signed install script (fingerprint in SECURITY.md):

```
v=X.Y.Z
curl -fsSLO https://github.com/ihashib/pahara/releases/download/v$v/install.sh
curl -fsSLO https://github.com/ihashib/pahara/releases/download/v$v/install.sh.sig
curl -fsSLO https://raw.githubusercontent.com/ihashib/pahara/v$v/packaging/allowed_signers
ssh-keygen -Y verify -f allowed_signers -I release@pahara -n pahara-release -s install.sh.sig < install.sh
sudo bash install.sh $v
```

Verify packages the same way: check `SHA256SUMS.sig`, then `sha256sum -c --ignore-missing SHA256SUMS`.
The install script refuses downgrades unless `ALLOW_DOWNGRADE=1`.

## Setup

`sudo pahara setup` asks for:

1. Profile: server or workstation (suggested from the machine: a battery or a graphical login
   suggests workstation). See [Profiles](#profiles).
2. Mail: SMTP URL (`smtps://host:465` or `smtp://host:587`), login, password, recipients.
3. Audit schedule: daily/weekly/monthly, hour, time zone.
4. Owners: the accounts of the people who work on the machine, and which of each account's SSH
   keys are theirs.
5. Response to a break-in sign: isolate (server default), lockdown or email (workstation
   default), and which addresses may still SSH in during isolation.
6. Response to a critical audit finding: lockdown (server default, shows what it stops) or email
   only (workstation default).
7. Optional: an `agent` account for running AI agents (see [AI agents](#ai-agents)).
8. Optional: silence alarm URL, syslog server.

Every question has a flag (`pahara setup --help`); `--yes` takes the defaults.

Before changing anything, setup checks for systemd, auditd, nftables, valid settings and a working
mail login, and lists every problem it finds. A refused login says why (e.g. Gmail needing an app
password) and lets you retype it. Then it shows the full list of changes and asks to continue.

It then writes the settings, creates the `pahara` service user, loads the audit rules, places the
decoys, installs the audit timer, takes the baseline, starts the services and sends a test email.
If any step fails, everything is rolled back. If you interrupt it with Ctrl-C, run
`sudo pahara setup --remove`.

Setup prints a recovery code once at the end. Keep it somewhere off the machine; it's needed to
remove pahara if email stops working.

If `/etc/server-audit.conf` (the older shell version) exists, its settings are used as defaults;
anything you pass on the command line or type in takes priority.

Re-running setup is safe and never accepts changes made in the meantime; use
`pahara audit --accept` for that.

## Hardening a new machine

```
sudo pahara harden                         list steps and their state
sudo pahara harden --apply ssh firewall    apply steps (or --apply all)
sudo pahara harden --confirm ssh           keep an SSH or firewall change (from a new login)
sudo pahara harden --undo fail2ban         revert a step
```

| Step | Change |
|---|---|
| updates | automatic security updates (unattended-upgrades or dnf-automatic) |
| firewall | ufw: deny incoming except SSH (rate-limited), Tailscale and services you keep |
| ssh | key-only login, root only with a key, no X11/agent forwarding |
| fail2ban | SSH bans that grow on repeat; never your own or Tailscale addresses |
| kernel | sysctl settings checked by the hardening score (`/etc/sysctl.d/90-pahara.conf`) |
| auditd | install auditd (re-run `pahara setup` after) |
| time | clock sync |
| io_uring | disable io_uring (opt-in, not in `all`) |

Safeguards:

- The firewall allows SSH and Tailscale first and keeps current listeners unless you say otherwise.
  It does nothing on firewalld machines.
- SSH hardening is refused if your account has no key.
- `sshd -t` checks the new config before reload; open sessions stay.
- SSH and firewall changes roll back after 10 minutes unless confirmed from a new login.
- Changed files are backed up in `/var/lib/pahara/harden`.

Docker-published ports bypass ufw. Bind them to `127.0.0.1` if they shouldn't be public.

## Emails

Subjects start with a severity mark: 🔴 break-in or critical, 🟠 important, 🟡 worth a look,
🔵 information, 🟢 all clear.

- **Alerts** (within ~15 s): alerts of the same kind are grouped, and each group says what
  happened, whether it's likely a problem and what to do, with the raw lines at the end. Alerts from
  inside a container name the container.
- **Daily digest** at `alerts.digest_hour` (09:00): everything else, grouped and counted.
- **Audit result** after every audit, including "all clear".
- **Break-in sign** emails are sent immediately (see [Automatic response](#automatic-response)).

Alerts cover new logins, root or password logins, decoys, suspicious commands, kernel modules,
account/SSH/sudoers/PAM/startup/firewall changes, new ports or Tailscale devices, large uploads,
connections to known attacker ports, programs running from temp dirs, USB storage, new outbound
shells, wiped login records, forged log lines, and pahara's own health.

Noise control:

- Batches every 15 s, or every 10 minutes when more than 6 emails went out in the last hour.
- An exact repeat within an hour goes to the digest.
- Noisy kinds are capped at `alerts.per_day`; the rest go to the digest.
- Break-in signs, logins, decoys, account and file changes, kernel events, serious commands and
  pahara's health are always emailed.
- `sudo pahara ack <id>` holds back one alert's repeats for 24 hours (never break-in signs).
- Unsent mail is kept on disk and retried, including after restarts.

### Silence alarm

`heartbeat.url` is called every `heartbeat.every_minutes` (5) while the watch receives data and
email and push channels work. If the machine, pahara or mail fails, the calls stop and the
service alerts you. `heartbeat.audit_url` is called after each audit.

## Push and webhooks

Add a second channel so one failing mail account can't silence pahara. Both are outbound only.

```toml
[ntfy]
url = "https://ntfy.example.org/your-topic"   # on ntfy.sh, use a reserved topic + token
levels = ["urgent", "alert"]                  # also "digest"
detail = "summary"

[webhook]
url = "https://hooks.example.org/pahara"
levels = ["urgent", "alert"]
detail = "summary"
format = "json"                               # or "slack", "discord"
```

Secrets go in `secrets.toml`: `ntfy_token`, `webhook_secret`. With a secret, requests carry
`X-Pahara-Timestamp` and `X-Pahara-Signature: sha256=<HMAC-SHA256(secret, timestamp + "." + body)>`.

`detail = "summary"` sends only the machine, level, and alert kinds and counts; `"full"` sends what
the email says. Three failures in a row are reported by email and pause the silence alarm.
`sudo pahara test-notify` tests both.

## Profiles

| | server | workstation |
|---|---|---|
| For | a quiet production machine | a machine people work on |
| Critical audit finding | lockdown | email |
| Break-in sign | isolate | email |
| Decoys in home folders | off | on |
| Hardening checks for a machine you sit at | laptops only | yes |
| Owners' and containers' programs in temp folders | alert | note |
| Ports opened or closed | alert | note; UDP on random high ports (32768-60999) ignored |
| Silence alarm | advised | optional (a laptop going offline is normal) |

Break-in signs are judged the same on both. Every default can be changed. Settings written
before profiles existed are `server`. To change: `profile = "workstation"` in the settings, then
restart the services. This doesn't touch the responses already in the settings: for a workstation
also set `live = "email"` and `on_critical = "email"` under `[response]`.

## Owners

Owners are the people who work on the machine. They are known by SSH key (and Tailscale login),
never by address: many people can share one IPv4 address.

- An owner's key: a note, from any address.
- Any other key on an owner's account: an urgent alert, every time.
- Password and root logins: an alert, as without owners.
- Accounts that aren't owners (deploy users): new keys and addresses are learned on first sight.

With no owners set, every account works the last way.

```
sudo pahara owners list
sudo pahara owners add USER                    # all keys in USER's authorized_keys
sudo pahara owners add USER --key SHA256:...   # only this key
sudo pahara owners remove USER [--key SHA256:...]
```

An account's `authorized_keys` can hold other people's keys; register only the owner's own. Every
change to the owners is emailed with the rest of the settings' changes.

## AI agents

Claude Code, Codex, Gemini CLI, Aider, Cursor agent, Copilot CLI and others (plus
`agents.programs`) get no owner trust on either profile, even though they run as you. They may
work freely in their workspace: the folder they were started in. Started in a home folder (or
higher), the workspace leaves out hidden folders and other people's homes.

| An agent... | |
|---|---|
| builds, tests, commits, runs containers, edits its workspace | logged (`sudo pahara agents`) |
| matches a pattern that alerts for anyone else | noted in the digest |
| deletes outside its workspace (temp folders are fine) | alert |
| reads credentials (SSH keys, cloud and GitHub tokens, browser stores, keyrings, `.env` outside its workspace) | frozen |
| writes startup files (shell rc, crontabs, systemd units, autostart, `authorized_keys`, `~/.ssh/config`) | frozen |
| runs `sudo`, `su` or `pkexec`; touches pahara or the audit system | frozen |
| opens a decoy (a folder-wide search only alerts) | frozen |

Frozen means stopped with SIGSTOP, with everything under it, and emailed; nothing is killed.

```
sudo pahara agents                  running and frozen agents, recent commands
sudo pahara agents resume [PID]     let it go on
sudo pahara agents kill [PID]       end it
```

`agents.freeze = false` alerts instead of freezing.

The strongest setup is a separate account (setup offers `agent`, or list any in `agents.users`):
everything it runs counts as an agent's, and the kernel keeps it from your keys and files. Start
agents with `sudo -iu agent`; share a project with it through a group or an ACL.

## Credentials, startup files, hidden programs

On every profile, never quieted:

- **Credential files** in home folders (private SSH keys, cloud, GitHub, Docker and Kubernetes
  tokens, `.netrc`, `.npmrc`, GPG private keys, browser cookie and password stores): a read by
  anything but the file's own tools alerts; by an agent, freezes it. Listing a key folder (a search
  tool, `ls -l`) opens no key and only goes in the digest. A backup program that reads them: add
  its full path to `agents.credential_readers`.
- **Startup files** (shell rc files, `~/.ssh/config`, `authorized_keys`, autostart, user systemd
  units): a write by a script, job or service alerts; by an agent, freezes it; by an owner at
  their terminal on a workstation, a note with the diff. A new line that downloads and runs,
  decodes, opens a connection or forces a library alerts whoever wrote it.
- **Programs with no file** (loaded into memory, or deleted after starting): alert.
- **A shell on a network connection**: one that connected out (a reverse shell) is a break-in
  sign; one on a listening port (a bind shell, an inetd service) alerts.
- **A shell started by a web or database service** (`alerts.service_users`) outside any login
  session: how a web shell (PHP `system()`) or a database command exploit (Postgres
  `COPY ... FROM PROGRAM`) runs. Alerts. `sudo -u www-data`, the account's cron jobs and PHP's
  `mail()` (exactly `sh -c "/usr/sbin/sendmail -t -i [-f<address>]"`) don't count. A service
  that runs shells by design (Postgres `archive_command`, a systemd unit running `sh` as
  `www-data`): remove its account from the list.
- **The decoy login name**: decoy files carry a made-up account name, random per machine (shown by
  `pahara decoys list`). An SSH login attempt with it means someone read a decoy, here or from a
  copy taken elsewhere: alert, and the address is banned at once.

The watched files are refreshed by setup and by every audit, as keys and profiles come and go.

## Automatic response

Triggers (each needs root to cause):

- a decoy opened by root in a terminal (a system search/copy tool like `grep -r` or `tar` gives an
  alert instead; only listing it, as `ls -l` does, goes in the digest)
- a known attack tool running as root, identified by the executable the kernel reports
- `/etc/ld.so.preload` being set
- a new uid 0 account (one that already existed at install is only reported)

Then:

1. **Isolate** (`response.live = "isolate"`): all traffic is cut except SSH from
   `response.isolate_allow_ssh_from`, Tailscale SSH, and the alert email. Without Tailscale and
   without listed addresses, it locks down instead. Alternatives: `lockdown` (stops what
   `[lockdown]` lists) or `email` (no action).
2. Save evidence to `/var/lib/pahara/evidence/` (processes, connections, logins, the program).
3. Optionally end the login session (`response.end_session`, off by default).
4. Email immediately.

Later signs are reported as "already responded".

If it was you: `sudo pahara release` (isolation) or `sudo pahara unlock` (lockdown).
If not: keep it isolated, snapshot the disk, rebuild from a clean image and rotate every credential.

Isolation lasts until released or the machine restarts. `response.isolate_max_hours` sets a time
limit.

## Audit

Checks:

- Break-in signs: SSH keys, accounts, uid 0, setuid files, package-verified system files, sudoers,
  startup files, `ld.so.preload`, miners and temp-dir programs, hidden processes and modules, SSH
  settings, password logins.
- Vulnerabilities with fixes: OS updates, Ubuntu Pro, pending kernel reboot, CPU flaws, programs on
  old libraries, container images and app libraries (trivy).
- Hardening score (0–100) with a fix for each failed check. On a workstation (or laptop) it also
  checks disk encryption, Secure Boot, automatic login, SSH keys with no passphrase, how long sudo
  remembers your password (anything running as you, an agent included, can use it) and an SSH
  server open to the network.
- Kernel exploit surface, taint, eBPF programs, microcode, ECC errors, firmware, IOMMU, Thunderbolt.
- Exposure: public ports, Tailscale ports/devices, containers with host access, Docker API on TCP.
- Certificates (`[certs]`), backups (`[backups]`), outside port scan (`scan.outside_targets`).

Results:

- **Critical**: root-only intrusion signs (extra uid 0, `ld.so.preload`, modified system binaries,
  hidden processes/modules, miner as root). Emailed first, then a lockdown stops what `[lockdown]`
  lists (`response.on_critical = "email"` only reports).
- **Needs your check**: root-only changes that may be yours (new keys, users, sudoers, setuid-root
  files, SSH settings, password logins).
- **Warnings**: vulnerabilities, hardening regressions, new ports, expiring certificates, stale
  backups.

After intended changes, `sudo pahara audit --accept` makes the current state the baseline.
`sudo pahara audit --dry-run` runs an audit and prints the report without emailing.

## Bans

One IPv4 address can stand for a whole mobile network or office (carrier-grade NAT), so a ban blocks
only what the attack needs:

| After | Blocked | For |
|---|---|---|
| `autoban.ssh_fails` (5) failed SSH logins in 10 minutes (left to fail2ban if it runs) | SSH ports | `autoban.hours` (24) |
| `autoban.web_hits` (3) web probes in 10 minutes in `autoban.web_logs` | web ports (80, 443) | `autoban.web_hours` (1) |
| blocked packets to `autoban.scan_ports` (10) ports in 2 minutes (needs ufw logging) | everything but the web ports | `autoban.hours` |

IPv6 bans cover the /64. Never banned: private, Tailscale and reserved ranges; addresses that logged
in with a key; current SSH sessions; `autoban.never`; `response.isolate_allow_ssh_from`; the
machine's own addresses, gateways and DNS; mail, alarm, push and log servers; `scan.outside_targets`.

`sudo pahara bans`, `sudo pahara unban <ip>`.

Behind a shared IPv4 address (a NAT VPS, a home router): listeners on the machine's private
address count as exposed, and isolation and SSH bans follow the ports sshd listens on, so nothing
needs setting.

## Locked out

| Situation | Fix |
|---|---|
| Banned | from another address, Tailscale or the console: `sudo pahara unban <ip>` |
| Isolated | Tailscale or a listed address: `sudo pahara release`; or the console; or restart from the provider panel |
| Lockdown stopped your tunnel | SSH, Tailscale or console: `sudo pahara unlock` |
| `harden` change cut you off | wait 10 minutes, or from the console: `sudo pahara harden --undo <step>` |

A lockdown never stops SSH, Tailscale or pahara, even if the settings name them.

## Commands

All need `sudo`.

```
pahara status                    normal / isolated / locked down, responses, email health,
                                 services, next and last audit, bans
pahara report                    the last audit report (same as its email)
pahara alerts [ID] [-n 30] [--raw] recent alerts, repeats folded; ID: one in full; --raw: every event
pahara ack <id>                  hold back an alert's repeats for 24 h
pahara audit [--dry-run]         run an audit now (--dry-run: print only)
pahara audit --accept            accept the current state as baseline
pahara check-config              check the settings
pahara test-mail                 send a test email
pahara test-notify               test ntfy and webhook
pahara bans / unban <ip>         list or lift bans
pahara release                   lift isolation
pahara unlock                    lift a lockdown, restore saved crontabs
pahara owners list|add|remove    who works here (by SSH key)
pahara agents [resume|kill PID]  AI agents: running, frozen, recent commands
pahara decoys list|install|remove
pahara harden [--apply ...|--confirm STEP|--undo STEP]
pahara setup [--remove]          set up, or switch off (emailed code)
pahara purge [--backup]          uninstall (emailed code)
pahara migrate                   import /etc/server-audit.conf
pahara default-config            print all settings with defaults
pahara timer-unit                print the audit timer
```

## Settings

`/etc/pahara/config.toml`; `pahara default-config` prints every key. Unknown keys are errors.
Secrets in `/etc/pahara/secrets.toml` (root, mode 600): `smtp_password`, `ntfy_token`,
`webhook_secret`.

After editing: `sudo systemctl restart pahara-analyzer pahara-collector pahara-responder`.
Re-run `sudo pahara setup` after changing the schedule, decoys or remote logging.

### profile
`"server"` (default) or `"workstation"`, at the top of the file. See [Profiles](#profiles).

### [mail]
| Key | Default | |
|---|---|---|
| smtp_url | `smtps://smtp.gmail.com:465` | `smtps://host:465` or `smtp://host:587` (STARTTLS) |
| username | | SMTP login |
| from | | sender (default: username) |
| to | | recipients |

### [schedule]
| Key | Default | |
|---|---|---|
| every | `daily` | `daily`, `weekly`, `monthly` |
| day | | weekly `mon`..`sun`, monthly `1`..`28` |
| hour | 1 | 0–23 |
| timezone | | IANA name; empty = system |

### [alerts]
| Key | Default | |
|---|---|---|
| per_day | 10 | cap per noisy kind |
| digest_hour | 9 | digest time |
| known_login_alert | false | alert on every login |
| service_users | www-data, nginx, postgres, mysql, redis, … | accounts whose shells alert |

### [response]
| Key | Default | |
|---|---|---|
| on_critical | `lockdown` | audit: `lockdown` or `email` |
| live | `isolate` | watch: `isolate`, `lockdown` or `email` |
| end_session | false | also end the login session |
| isolate_allow_ssh_from | [] | addresses/ranges allowed during isolation |
| isolate_max_hours | 0 | 0 = until released |

### [lockdown]
| Key | Default | |
|---|---|---|
| stop_docker | true | stop running containers |
| kill_names | ["cloudflared", "ngrok"] | stop by exact name (e.g. tunnels) |
| stop_units | [] | systemd units to stop |
| kill_ports | [] | stop listeners on these TCP ports |
| kill_patterns | [] | stop processes matching the command line |
| crontab_users | [] | save and clear these crontabs |

### [heartbeat]
| Key | Default | |
|---|---|---|
| url | | silence alarm URL |
| every_minutes | 5 | |
| audit_url | | called after each audit |

### [remote_syslog]
| Key | Default | |
|---|---|---|
| target | | `host:port` |
| tls | true | |

### [decoys]
| Key | Default | |
|---|---|---|
| enabled | true | |
| count | 4 | random per machine |
| in_homes | false | also in users' homes |
| files | [] | fixed paths instead of random |
| ignore_exe | tracker | programs allowed to read decoys |

### [autoban]
| Key | Default | |
|---|---|---|
| enabled | true | |
| hours | 24 | SSH and scan bans |
| web_hours | 1 | web-probe bans (shared addresses carry real visitors) |
| ssh_fails | 5 | per 10 minutes |
| scan_ports | 10 | per 2 minutes |
| web_logs | [] | access logs to read |
| web_hits | 3 | per 10 minutes |
| never | [] | never ban these |

### [outbound]
| Key | Default | |
|---|---|---|
| enabled | true | learn outbound programs, report new ones |
| learn_days | 3 | learning period |

### [usb]
| Key | Default | |
|---|---|---|
| alerts | true | |

### [certs]
| Key | Default | |
|---|---|---|
| hosts | [] | `host:port` to check |
| files | [] | certificate files (globs allowed) |
| warn_days | 21 | |

### [backups]
| Key | Default | |
|---|---|---|
| paths | [] | newest file must be recent and not much smaller |
| max_age_hours | 26 | |
| check_command | [] | e.g. `["restic", "-r", "/srv/restic", "check"]` |

### [thresholds]
| Key | Default | |
|---|---|---|
| net_tx_mb_hour | 3000 | large upload |
| net_rx_mb_hour | 10000 | large download |
| load_minutes | 15 | CPU hog duration |
| disk_pct | 95 | |
| disk_grow_gb_hour | 3 | |
| ssh_fail_warn | 3000 | |
| suspect_ports | 1337, 3333, 4444, … | attacker/miner ports |

### [scan]
| Key | Default | |
|---|---|---|
| vuln_paths | [] | extra paths for trivy |
| outside_targets | [] | machines to port-scan |
| outside_ports | [] | empty = ~60 common ports |

If the scanned machines run pahara, add this machine to their `autoban.never`.

### [agents]
| Key | Default | |
|---|---|---|
| enabled | true | watch AI agents |
| freeze | true | freeze an agent that reaches too far (false: alert only) |
| programs | [] | extra agent program names |
| markers | [] | extra environment markers (`NAME` or `NAME=VALUE`) |
| users | [] | accounts that only run agents |
| credential_readers | [] | programs (full paths) allowed to read credential files, e.g. a backup tool |

### [[owner]]
One block per person.

| Key | Default | |
|---|---|---|
| user | | login account |
| keys | [] | SSH key fingerprints (`SHA256:...`, from `ssh-keygen -lf`) |
| tailscale | "" | Tailscale login (`name@example.com`) |

## Files

| Path | |
|---|---|
| `/usr/bin/pahara` | binary |
| `/etc/pahara/config.toml` | settings (root, group `pahara`) |
| `/etc/pahara/secrets.toml` | secrets (root only) |
| `/var/lib/pahara/` | audit state, baseline, flags |
| `/var/lib/pahara/evidence/` | evidence (root only) |
| `/var/lib/pahara/watch/` | `events.log`, `agents.log`, digest, mail queue |
| `/var/lib/pahara/last-report.txt` | the last audit report (`pahara report`) |
| `/var/lib/pahara/frozen-agents.json` | frozen agents (`pahara agents`) |
| `/var/lib/pahara/harden/` | backups from `harden` |
| `/etc/audit/rules.d/05-pahara-decoys.rules` | decoy watch rules |
| `/etc/audit/rules.d/06-pahara-homes.rules` | credential and startup file watch rules |
| `/usr/lib/systemd/system/pahara-*` | units and timer |

## Resource use

The three services use under 15 MB of their own memory and under 0.5% CPU idle; each is capped at
10% CPU and 100 MB (soft limit 80 MB). An audit takes a few minutes, mostly package verification
and trivy. On busy build machines `pahara setup --no-commands` stops recording every command (and
with it command and decoy detection).

## Troubleshooting

| Symptom | Fix |
|---|---|
| No test email | `sudo pahara test-mail` shows the server error |
| Unclear alert | `sudo pahara alerts ID` (what it means, what to do), `--raw` for every event |
| Repeating alert | `sudo pahara ack <id>`, or adjust `alerts.per_day` |
| Audit flags your own change | `sudo pahara audit --accept` |
| No decoy or command alerts | auditd not running: `sudo pahara harden --apply auditd`, then `sudo pahara setup` |
| "The audit system stopped recording" | the disk filled and auditd suspended itself: free space, then `sudo auditctl --signal resume` |
| Backup tool trips a decoy | add it to `decoys.ignore_exe` |
| A service shows `failed` | `sudo journalctl -u pahara-analyzer -n 50`; `sudo pahara check-config` |
| Silence alarm fires, machine up | mail or a push channel is failing: `pahara status`, `test-mail`, `test-notify` |
| No port-scan bans | enable ufw logging; firewalld isn't supported yet |

If the settings file has an error, the watch keeps the last good settings and alerts you.

## Uninstall

```
sudo pahara purge
```

Lifts any lockdown or isolation, removes bans, stops the services, removes decoys, audit rules and
log forwarding, restores auditd's settings, deletes `/etc/pahara`, `/var/lib/pahara`, the `pahara`
user and the package, then checks nothing is left.

- Evidence, alert history and audit results are kept in `/root/pahara-records-<time>`
  (`--delete-evidence` removes them too). `apt purge` keeps them as well.
- It offers a full backup first (`/root/pahara-backup-<time>.tar.gz`, includes the mail password).
  Restore with `sudo tar -xzf FILE -C /`.
- It needs a code sent to the alert email (10 minutes, 3 tries), or the recovery code from setup.
  `apt remove pahara` is refused unless `pahara purge` or `pahara setup --remove` approved it in
  the last 10 minutes.
- Only pahara's own fixed paths are deleted, each checked against system paths, symlinks and
  ownership. Decoys are deleted only if unchanged.

Stopping a pahara service without the code sends an email. Root can still kill everything at once;
the silence alarm covers that.

`setup --remove` (also needs the code) switches pahara off but keeps settings, logs and evidence.
