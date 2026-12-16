#!/bin/bash
# Live watch end to end in a throwaway container: collector as root, analyzer as an unprivileged user, emails to an
# outbox folder, a fake audit log instead of auditd.
set -u
B=/opt/pahara; pass=0; fail=0
ok() { echo "PASS $*"; pass=$((pass+1)); }; no() { echo "FAIL $*"; fail=$((fail+1)); }
useradd -r -M -s /usr/sbin/nologin pahara; useradd -u 1001 -M -s /bin/bash other
mkdir -p /etc/pahara /var/lib/pahara/watch /run/pahara /var/log/audit /out /root/.ssh /etc/sudoers.d
printf '[mail]\nusername = "me@example.com"\nto = ["me@example.com"]\n[alerts]\nper_day = 10\n[ntfy]\nurl = "https://ntfy.example.org/t"\nlevels = ["urgent", "alert", "digest"]\n' >/etc/pahara/config.toml
chmod 644 /etc/pahara/config.toml
touch /var/log/audit/audit.log /var/log/dpkg.log
echo "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGoodKeyBodyForTheBaselineX me@laptop" >/root/.ssh/authorized_keys
# a user's own key file (later swapped for a link to /etc/shadow), and a line in shadow that must never leak
mkdir -p /home/other/.ssh; echo "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOtherUsersOwnKeyBodyXXXXXXXX other@pc" >/home/other/.ssh/authorized_keys
chown -R other: /home/other; echo 'leakmarker:!:19000::::::' >>/etc/shadow
$B decoys install >/dev/null && ok "decoys installed" || no "decoys install"
D1=$(awk '$1=="pahara-decoy1"{print $3}' /var/lib/pahara/decoys); [ -f "$D1" ] && ok "decoy file exists ($(stat -c %a "$D1"))" || no "no decoy file"
chown -R pahara /var/lib/pahara/watch /out /run/pahara; chgrp pahara /var/lib/pahara/decoys
setpriv --reuid=pahara --regid=pahara --clear-groups $B analyzer --outbox /out >/tmp/analyzer.log 2>&1 &
sleep 2
$B collector --tick 1 >/tmp/collector.log 2>&1 &
sleep 8   # first round: baseline of files and state
# A non-root process must not be able to talk to the analyzer.
[ "$(stat -c %a /run/pahara/collector.sock)" = 600 ] && ok "socket is 600" || no "socket mode $(stat -c %a /run/pahara/collector.sock)"
python3 -c 'print()' 2>/dev/null >/dev/null
# 1 decoy read (audit log), 2 sudoers change, 3 new SSH key, 4 program in /tmp, 5 package upgrade
printf 'type=SYSCALL msg=audit(1700000000.1:901): arch=c000003e syscall=257 success=yes exit=3 pid=4242 auid=1001 uid=0 euid=0 comm="cat" exe="/usr/bin/cat" tty=pts0 key="pahara-decoy1"\ntype=EOE msg=audit(1700000000.1:901):\n' >>/var/log/audit/audit.log
echo "other ALL=(ALL) NOPASSWD:ALL" >/etc/sudoers.d/evil
echo "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEvilKeyBodyAddedByTheAttackerXX attacker@evil" >>/root/.ssh/authorized_keys
cp /usr/bin/sleep /tmp/sleepy && /tmp/sleepy 60 &
echo "2026-12-14 06:00:01 upgrade curl:amd64 8.5.0-2 8.5.0-3" >>/var/log/dpkg.log
su other -c 'ln -sf /etc/shadow /home/other/.ssh/authorized_keys'
# persistence by link only: what `systemctl enable` does
mkdir -p /etc/systemd/system/multi-user.target.wants; ln -s /usr/lib/systemd/system/evil.service /etc/systemd/system/multi-user.target.wants/evil.service
# the same decoy read with no terminal (a job or a remote command): alert at once, but no automatic response
printf 'type=SYSCALL msg=audit(1700000000.2:902): arch=c000003e syscall=257 success=yes exit=3 pid=4243 auid=1001 uid=0 euid=0 tty=(none) comm="cat" exe="/usr/bin/cat" key="pahara-decoy1"\ntype=EOE msg=audit(1700000000.2:902):\n' >>/var/log/audit/audit.log
sleep 35
all=$(cat /out/* 2>/dev/null)
echo "$all" | grep -q "multi-user.target.wants/evil.service" && echo "$all" | grep -q "link -> /usr/lib/systemd/system/evil.service" && ok "a service enabled by a link alone is an alert" || no "link persistence missed"
push=$(cat /out/push/*push-ntfy.txt 2>/dev/null)
echo "$push" | grep -q "Title: \[.*\] BREAK-IN SIGN" && echo "$push" | grep -q "Priority: 5" && ok "ntfy: the break-in sign was pushed, top priority" || no "ntfy: no urgent push: $(ls /out/push 2>&1 | head -3)"
echo "$push" | grep -q "alert(s): .*change" && ok "ntfy: alerts pushed as kinds and counts" || no "ntfy: no alert summary"
echo "$push" | grep -qE "$D1|attacker@evil|leakmarker|sudoers.d/evil" && no "ntfy summary carried details" || ok "ntfy summaries carry no paths, keys or names"
$B alerts -n 50 | grep -q "\[id [0-9a-f]\{8\}\]" && ok "pahara alerts lists alerts with their ids" || no "pahara alerts: $($B alerts -n 3 2>&1)"
! grep -rq leakmarker /out /tmp/analyzer.log /tmp/collector.log /var/lib/pahara 2>/dev/null && ok "a home key file linked to /etc/shadow leaks nothing" || no "shadow content leaked"
echo "$all" | grep -q "BREAK-IN SIGN: decoy" && ok "decoy read -> immediate break-in email" || no "no decoy email"
echo "$all" | grep -q "$D1 by /usr/bin/cat, user other (as root)" && ok "email names the file, program and user" || no "decoy email details"
echo "$all" | grep -q "new file: /etc/sudoers.d/evil" && echo "$all" | grep -q "+other ALL=(ALL) NOPASSWD:ALL" && ok "sudoers change -> alert with the diff" || no "sudoers alert"
echo "$all" | grep -q "+ssh-ed25519 ... attacker@evil" && ok "new SSH key -> alert, key body hidden" || no "ssh key alert"
echo "$all" | grep -q "EvilKeyBody" && no "a key body leaked into email" || ok "no key body in any email"
echo "$all" | grep -q "PROGRAM RUNNING FROM A TEMP FOLDER" && ok "program in /tmp -> alert" || no "tmp program alert"
echo "$all" | grep -q "DECOY FILE OPENED by a program with no terminal" && ok "decoy read with no terminal -> alert, no response" || no "no-terminal decoy alert"
grep -q '"cat":"package"' /var/lib/pahara/watch/digest.jsonl 2>/dev/null && ok "package upgrade -> digest, not an email" || no "package not in digest"
echo "$all" | grep -q "upgrade curl" && no "package upgrade was emailed" || ok "routine events stay out of alert emails"
n=$(find /out -maxdepth 1 -type f | wc -l); [ "$n" -le 3 ] && ok "$n emails for 5 events (batched)" || no "$n emails (not batched)"
grep -q "secrets.toml" /var/lib/pahara/watch/*.json* 2>/dev/null && no "secret path in analyzer state" || ok "analyzer state holds no secrets"
[ "$(stat -c %U /var/lib/pahara/collector/snap 2>/dev/null)" = root ] && ok "file copies stay root-only (collector)" || no "collector snapshot ownership"
echo "== $pass passed, $fail failed"; [ $fail = 0 ] || { echo "--- analyzer log"; tail -5 /tmp/analyzer.log; echo "--- outbox"; echo "$all" | head -40; exit 1; }
