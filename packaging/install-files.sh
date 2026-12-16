#!/usr/bin/env bash
# Put the files from an unpacked release tarball in place (run from inside it, as root), then: sudo pahara setup
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "run as root"; exit 1; }
cd "$(dirname "$0")"
install -D -m 755 bin/pahara /usr/bin/pahara
install -d /usr/lib/systemd/system /usr/lib/sysusers.d /usr/lib/tmpfiles.d /usr/share/pahara/audit /usr/share/doc/pahara
install -m 644 systemd/* /usr/lib/systemd/system/
install -m 644 sysusers.d/pahara.conf /usr/lib/sysusers.d/
install -m 644 tmpfiles.d/pahara.conf /usr/lib/tmpfiles.d/
install -m 644 audit/pahara.rules /usr/share/pahara/audit/
install -m 644 doc/* /usr/share/doc/pahara/
if [ -d /run/systemd/system ]; then
  systemd-sysusers /usr/lib/sysusers.d/pahara.conf || useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin pahara || true
  systemd-tmpfiles --create /usr/lib/tmpfiles.d/pahara.conf || true
  systemctl daemon-reload || true
else
  id pahara >/dev/null 2>&1 || useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin pahara
fi
echo "pahara $(/usr/bin/pahara --version | cut -d' ' -f2) installed. Next: sudo pahara setup"
