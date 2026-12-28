#!/usr/bin/env bash
# Build a .deb from a release tarball's contents (no debhelper needed): packaging/deb/build-deb.sh x86_64-unknown-linux-musl
set -euo pipefail
cd "$(dirname "$0")/../.."
target=${1:?target triple}
case ${target%%-*} in x86_64) darch=amd64 ;; aarch64) darch=arm64 ;; *) echo "unknown arch"; exit 1 ;; esac
version=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1); dver=${version/-/\~}
# dev builds: the commit's time and hash, so each one installs over the last (0.1.0~dev+202612200540.4f198da)
case $version in *-dev)
  dver="$dver+$(git -c safe.directory='*' log -1 --format=%cd.%h --date=format:%Y%m%d%H%M)" ;;
esac
root=dist/deb-$darch; rm -rf "$root"
install -D -m 755 "target/$target/release/pahara" "$root/usr/bin/pahara"
install -d "$root/usr/lib/systemd/system" "$root/usr/lib/sysusers.d" "$root/usr/lib/tmpfiles.d" "$root/usr/share/pahara/audit" "$root/usr/share/doc/pahara" "$root/DEBIAN"
install -m 644 packaging/systemd/* "$root/usr/lib/systemd/system/"
install -m 644 packaging/sysusers.d/pahara.conf "$root/usr/lib/sysusers.d/"
install -m 644 packaging/tmpfiles.d/pahara.conf "$root/usr/lib/tmpfiles.d/"
install -m 644 packaging/audit/pahara.rules "$root/usr/share/pahara/audit/"
install -m 644 README.md SECURITY.md THREAT_MODEL.md docs/manual.md "$root/usr/share/doc/pahara/"
install -m 644 LICENSE "$root/usr/share/doc/pahara/copyright"
cat > "$root/DEBIAN/control" <<C
Package: pahara
Version: $dver
Architecture: $darch
Maintainer: pahara maintainers <security@invalid>
Section: admin
Priority: optional
Recommends: auditd, nftables
Suggests: rsyslog, rsyslog-gnutls, fwupd
Homepage: https://github.com/ihashib/pahara
Description: light security agent: scheduled audit, live watch, careful response
 Audits the machine on a schedule (break-in signs, vulnerabilities with fixes, hardening score), watches it live,
 emails only what needs a person (plus one digest a day), and on near-certain break-in signs saves evidence and
 cuts the machine off the network while keeping your way in. Run "sudo pahara setup" after installing.
C
cat > "$root/DEBIAN/postinst" <<'P'
#!/bin/sh
set -e
if [ "$1" = configure ]; then
  if [ -d /run/systemd/system ]; then
    systemd-sysusers /usr/lib/sysusers.d/pahara.conf || true
    systemd-tmpfiles --create /usr/lib/tmpfiles.d/pahara.conf || true
    systemctl daemon-reload || true
    # Upgrades restart what is already running; a first install waits for "pahara setup".
    for u in pahara-responder pahara-analyzer pahara-collector; do
      systemctl is-active --quiet "$u" && systemctl restart "$u" || true
    done
  elif ! id pahara >/dev/null 2>&1; then
    useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin pahara || true
  fi
  [ -f /etc/pahara/config.toml ] || echo "pahara installed. Next: sudo pahara setup"
fi
P
cat > "$root/DEBIAN/prerm" <<'P'
#!/bin/sh
set -e
# Removing the package (not upgrading): stop everything and take decoys, rules, bans and isolation away.
if [ "$1" = remove ] && [ -x /usr/bin/pahara ]; then
  # set up: removing it needs the owner's code (sudo pahara purge asks for it, then approves this removal)
  if [ -f /etc/pahara/config.toml ] && ! /usr/bin/pahara authorized; then
    echo "pahara: removing it needs a code sent to its alert email. Run: sudo pahara purge" >&2
    exit 1
  fi
  /usr/bin/pahara setup --remove </dev/null || true
fi
P
cat > "$root/DEBIAN/postrm" <<'P'
#!/bin/sh
set -e
# Purge (apt purge pahara, or pahara purge): settings, the mail password, state and the user go; the records stay.
if [ "$1" = purge ]; then
  # the record of what pahara saw (evidence, alert history, audit results) is kept in /root, root only;
  # if it can't be copied, nothing is deleted
  if [ -d /var/lib/pahara ]; then
    keep=/root/pahara-records-$(date +%Y%m%d-%H%M%S)
    for f in evidence watch/events.log watch/events.log.1 watch/digest.jsonl watch/queue.json unsent-report.txt last-warnings vulns.txt hardening.score last-run; do
      if [ -e "/var/lib/pahara/$f" ] || [ -L "/var/lib/pahara/$f" ]; then
        { [ -d "$keep" ] || mkdir -m 700 "$keep"; } && mkdir -p "$keep/$(dirname "$f")" \
          && cp -a --no-dereference "/var/lib/pahara/$f" "$keep/$f" || { echo "pahara: could not keep $f; nothing deleted" >&2; exit 1; }
      fi
    done
    [ -d "$keep" ] && echo "pahara: kept its records (evidence, alerts, audit results) in $keep"
  fi
  rm -rf /etc/pahara /var/lib/pahara /etc/systemd/system/pahara-audit.timer.d /run/pahara /run/pahara-responder
  # only pahara's own service account (system uid, no home, no login), never a person's account of that name
  if getent passwd pahara | grep -Eq '^pahara:[^:]*:([1-9][0-9]{0,2}):[^:]*:[^:]*:/nonexistent:[^:]*/(nologin|false)$'; then
    userdel pahara 2>/dev/null || true
  fi
  getent passwd pahara >/dev/null || groupdel pahara 2>/dev/null || true
  if [ -d /run/systemd/system ]; then systemctl daemon-reload || true; fi
fi
P
chmod 755 "$root/DEBIAN/postinst" "$root/DEBIAN/prerm" "$root/DEBIAN/postrm"
# no "~" in the file name: GitHub renames such uploads, and SHA256SUMS would no longer match
deb=dist/pahara_${dver/\~/-}_$darch.deb
dpkg-deb --root-owner-group -Zxz --build "$root" "$deb" >/dev/null
echo "$deb"
