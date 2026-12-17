#!/bin/bash
# pahara purge in a clean container: removing needs the owner's code, a backup is kept, and the purge removes what
# pahara put there and NOTHING else. The whole filesystem (paths, types, modes, owners, sizes, file contents) is
# compared before the install and after the purge, with traps planted in pahara's own lists: decoy records pointing at
# system files, recorded "decoy folders" that are system folders, a link from its state folder to /etc.
set -u
pass=0; fail=0
ok() { echo "PASS $*"; pass=$((pass+1)); }; no() { echo "FAIL $*"; fail=$((fail+1)); }
snap() {
  find / -xdev \( -path /proc -o -path /sys -o -path /dev -o -path /tmp -o -path /run \) -prune -o \
    -printf '%p %y %m %U %G\n' 2>/dev/null | sort   # (no sizes: a folder's own size changes with its history; file contents are hashed below)
  find /etc /root /home /usr /var /opt /srv /boot -xdev -type f -exec sha256sum {} + 2>/dev/null | sort -k2
}
# what may differ after a purge: the package manager's own records, the backups useradd/userdel keep, the purge's
# backup archive, and the account database's shadow copies
allowed='^[<>] (/var/lib/(dpkg|apt)/|/var/log/(dpkg\.log|apt/|lastlog|faillog)|/var/cache/(debconf|apt)/|/etc/(passwd|group|shadow|gshadow)-( |$)|/root/pahara-(backup|records)-|[0-9a-f]{64}  /(var/lib/(dpkg|apt)/|var/log/(dpkg\.log|apt/|lastlog|faillog)|var/cache/(debconf|apt)/|etc/(passwd|group|shadow|gshadow)-$|root/pahara-(backup|records)-))'
tty() { script -qec "$1" /dev/null; }   # a terminal for the code prompt, fed from stdin

snap >/tmp/before
dpkg -i /opt/pkg.deb >/dev/null 2>&1 && ok "installed" || { no "dpkg -i"; exit 1; }
printf 'app-password\n' >/root/pw; chmod 600 /root/pw
pahara setup --yes --no-systemd --to me@example.com --username me@example.com --password-file /root/pw --isolate-allow 203.0.113.5 >/tmp/setup.log 2>&1
CODE=$(sed -n 's/.*RECOVERY CODE (shown once): \([A-Z0-9-]*\).*/\1/p' /tmp/setup.log)
[ -n "$CODE" ] && ok "setup showed a recovery code" || { no "no recovery code"; tail -20 /tmp/setup.log; }
[ "$(stat -c '%a %U' /etc/pahara/recovery)" = "600 root" ] && ! grep -q "$CODE" /etc/pahara/recovery && ok "only the code's hash is kept, root only" || no "recovery file"
rm -f /root/pw

# --- without the code nothing goes
dpkg --purge pahara >/tmp/dpkg.log 2>&1; [ -f /etc/pahara/config.toml ] && dpkg-query -W pahara >/dev/null 2>&1 \
  && grep -q "needs a code" /tmp/dpkg.log && ok "dpkg --purge refused without the code" || no "dpkg --purge went through: $(tail -3 /tmp/dpkg.log)"
pahara setup --remove </dev/null >/tmp/rm.log 2>&1; [ -f /etc/pahara/config.toml ] && grep -q "terminal" /tmp/rm.log \
  && ok "setup --remove refused with no terminal" || no "setup --remove: $(tail -2 /tmp/rm.log)"
printf 'nope\n12345678\nAAAAA-BBBBB-CCCCC-DDDDD\n' | tty "pahara purge --yes" >/tmp/wrong.log 2>&1
[ -f /etc/pahara/config.toml ] && grep -q "3 wrong codes" /tmp/wrong.log && ok "3 wrong codes: refused, nothing removed" || no "wrong codes: $(tail -3 /tmp/wrong.log)"

# --- traps in pahara's own lists: none of these may be touched
h=$(sha256sum /etc/hostname | cut -d' ' -f1); b=$(sha256sum /root/.bashrc | cut -d' ' -f1)
printf '%s /etc/hostname\n%s /root/.bashrc\n' "$h" "$b" >>/var/lib/pahara/decoys.sums
printf '/etc\n/usr/local\n/root\n/\n' >>/var/lib/pahara/decoys.dirs
ln -s /etc /var/lib/pahara/evidence/etc-link
# records pahara made: they must outlive the purge
echo "evidence bytes" >/var/lib/pahara/evidence/20261217-000000.tar.gz
mkdir -p /var/lib/pahara/watch && echo "2026-12-17T08:00:00Z ALERT decoy opened" >/var/lib/pahara/watch/events.log

# --- with the recovery code (the email can't go out here): backup, then everything goes
printf '%s\n' "$CODE" | tty "pahara purge --yes" >/tmp/purge.log 2>&1 && ok "purge with the recovery code" || { no "purge"; tail -20 /tmp/purge.log; }
grep -q "nothing of it is left" /tmp/purge.log && ok "purge says nothing is left" || no "purge: $(sed -n '/still here/,$p' /tmp/purge.log)"
bk=$(ls /root/pahara-backup-*.tar.gz 2>/dev/null | head -1)
[ -n "$bk" ] && [ "$(stat -c '%a %U' "$bk")" = "600 root" ] && tar -tzf "$bk" | grep -q 'etc/pahara/secrets.toml' \
  && ok "backup kept: root only, with settings and the mail password" || no "backup: $bk"
tar -tvzf "$bk" | grep -q 'evidence/etc-link -> /etc' && ! tar -tzf "$bk" | grep -q 'etc-link/passwd' \
  && ok "backup stores the link as a link (never follows it)" || no "backup followed the link"
rec=$(ls -d /root/pahara-records-* 2>/dev/null | head -1)
[ -n "$rec" ] && [ "$(stat -c '%a %U' "$rec")" = "700 root" ] && [ -f "$rec/evidence/20261217-000000.tar.gz" ] \
  && grep -q "decoy opened" "$rec/watch/events.log" && ok "records kept, root only: evidence and alert history" || no "records not kept: $rec"
[ -L "$rec/evidence/etc-link" ] && [ "$(readlink "$rec/evidence/etc-link")" = /etc ] && ! grep -rqs app-password "$rec" \
  && ok "records: links kept as links, no mail password" || no "records copied a link's target or the password"
grep -q "kept: /root/pahara-records-" /tmp/purge.log && ok "purge says where the records are" || no "purge did not say where the records are"
dpkg-query -W pahara >/dev/null 2>&1 && no "package still installed" || ok "package removed"
id pahara >/dev/null 2>&1 && no "user pahara left" || ok "user pahara removed"

snap >/tmp/after
diff /tmp/before /tmp/after | grep -E '^[<>]' | grep -vE "$allowed" >/tmp/diff
if [ -s /tmp/diff ]; then no "the purge changed more than pahara's own files:"; head -40 /tmp/diff; else ok "whole filesystem as before the install (only package records and the backup differ)"; fi
[ -f /etc/hostname ] && [ -f /root/.bashrc ] && [ -d /usr/local ] && [ -f /etc/passwd ] && ok "trapped system files and folders untouched" || no "a system file was removed"

# --- apt purge / dpkg --purge on its own keeps the records too
dpkg -i /opt/pkg.deb >/dev/null 2>&1
mkdir -p /var/lib/pahara/evidence && echo "second" >/var/lib/pahara/evidence/second.tar.gz
n0=$(ls -d /root/pahara-records-* | wc -l); sleep 1
dpkg --purge pahara >/tmp/dp.log 2>&1
n1=$(ls -d /root/pahara-records-* | wc -l)
[ "$n1" -gt "$n0" ] && ls /root/pahara-records-*/evidence/second.tar.gz >/dev/null 2>&1 && [ ! -e /var/lib/pahara ] \
  && ok "dpkg --purge keeps the records too" || no "dpkg --purge: $(cat /tmp/dp.log | tail -3)"
# --- --delete-evidence: gone on request
dpkg -i /opt/pkg.deb >/dev/null 2>&1
mkdir -p /var/lib/pahara/evidence && echo "third" >/var/lib/pahara/evidence/third.tar.gz
printf '%s\n' "$CODE" | tty "pahara purge --yes --no-backup --delete-evidence" >/tmp/purge2.log 2>&1
! ls /root/pahara-records-*/evidence/third.tar.gz >/dev/null 2>&1 && [ ! -e /var/lib/pahara ] \
  && ok "--delete-evidence deletes the records" || no "--delete-evidence: $(tail -3 /tmp/purge2.log)"
# --- a person's account called pahara is never removed
useradd -m -s /bin/bash pahara
dpkg -i /opt/pkg.deb >/dev/null 2>&1; dpkg --purge pahara >/dev/null 2>&1
[ -d /home/pahara ] && id pahara >/dev/null 2>&1 && ok "a person's account named pahara kept by the package purge" || no "a person's account was removed"
echo "== $pass passed, $fail failed"; [ $fail = 0 ]
