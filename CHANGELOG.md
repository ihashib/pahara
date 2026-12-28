# Changelog

## 0.1.0-beta.1

First public beta. Not yet recommended for production.

### What it does

- Live watch: logins, new accounts and SSH keys, sudo, firewall changes, new listening ports,
  kernel modules, USB storage, attack tools, and decoy files planted as traps.
- A shell started by a web or database service outside any login session (a web shell, a
  database command exploit) alerts. PHP's `mail()` does not.
- A made-up login name planted in the decoy files: an SSH attempt with it alerts and bans the
  address at once.
- Nightly audit: missing security updates, rootkit signs, a hardening score with fixes, Docker
  exposure, certificates, backups.
- Email alerts: urgent ones right away, the rest in a daily digest. Push and webhooks optional.
- Automatic response only on signs that need root: network isolation (your SSH and Tailscale
  stay up), evidence, an immediate email.
- AI agents under zero trust: frozen if they reach for credentials, startup files, root or
  pahara.
- Two profiles: `server` and `workstation`. On a workstation, port changes go to the digest, and
  the random UDP ports browsers and calls open are ignored.
- `pahara harden` for new machines, with automatic rollback if you lose access.

### Known limits

- No defence against code already running as root or in the kernel.
- Command rules match program names and can be evaded by renaming; decoys and file watches
  can't.
- A reverse shell that lives under a minute can be missed.
- Only listed credential types are watched.
- If auditd stops recording (a full disk), commands go unseen until it resumes; pahara alerts
  when auditd says so.
- Linux on x86_64 only (no ARM build yet); one machine per install; no central console.

See [THREAT_MODEL.md](THREAT_MODEL.md) for the full list.
