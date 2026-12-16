#!/bin/bash
# Decoy files against users who plant links, FIFOs and swaps in their own homes (run as root in a throwaway
# container). Root must never write, chown, date, read or delete anything through a path a user controls.
set -u
B=/opt/pahara; pass=0; fail=0
ok() { echo "PASS $*"; pass=$((pass+1)); }; no() { echo "FAIL $*"; fail=$((fail+1)); }
useradd -m -u 1001 -s /bin/bash alice; useradd -m -u 1002 -s /bin/bash mallory
mkdir -p /etc/pahara /var/lib/pahara
cat >/etc/pahara/config.toml <<'C'
[mail]
username = "me@example.com"
to = ["me@example.com"]
[decoys]
files = ["~/.ssh/server_root_key", "~/.aws/credentials.old", "/root/notes/x.txt", "/tmp/evil/decoy"]
C
# mallory points her folders at root's places before the install
su mallory -c 'ln -s /etc ~/.ssh; ln -s /root ~/.aws'
etc_before=$(stat -c '%u %g %a %Y' /etc); root_before=$(stat -c '%u %g %a' /root)
out=$($B decoys install 2>&1)
[ ! -e /etc/server_root_key ] && [ ! -e /root/credentials.old ] && ok "links planted in a home are not followed as root" || no "wrote through a planted link"
[ "$(stat -c '%u %g %a %Y' /etc)" = "$etc_before" ] && [ "$(stat -c '%u %g %a' /root)" = "$root_before" ] && ok "/etc and /root untouched (owner, mode, time)" || no "/etc or /root changed"
f=/home/alice/.ssh/server_root_key
[ "$(stat -c '%U %a' "$f" 2>/dev/null)" = "alice 600" ] && [ "$(stat -c '%U %a' /home/alice/.ssh)" = "alice 700" ] && ok "home decoy made by its owner (alice 600, folder 700)" || no "home decoy owner/mode: $(stat -c '%U %a' "$f" 2>&1)"
age=$(( ( $(date +%s) - $(stat -c %Y "$f" 2>/dev/null || date +%s) ) / 86400 ))
[ "$age" -ge 60 ] && ok "decoy dated $age days ago" || no "decoy date: $age days"
[ "$(stat -c '%U %a' /root/notes/x.txt 2>/dev/null)" = "root 600" ] && ok "system decoy in a root-only folder" || no "system decoy missing"
[ ! -e /tmp/evil ] && echo "$out" | grep -q "decoy skipped: /tmp/evil/decoy" && ok "no decoy below a folder others can write (/tmp)" || no "decoy made under /tmp: $out"
grep -q " 1001 /home/alice/.ssh/server_root_key" /var/lib/pahara/decoys && ! grep -q mallory /var/lib/pahara/decoys && ok "map has the owner; mallory's planted paths are not in it" || no "map: $(cat /var/lib/pahara/decoys)"
# removal: alice swaps one decoy for a FIFO and the other for a link to /etc/passwd
su alice -c 'rm ~/.ssh/server_root_key; mkfifo ~/.ssh/server_root_key; rm ~/.aws/credentials.old; ln -s /etc/passwd ~/.aws/credentials.old'
start=$(date +%s); timeout 60 $B decoys remove >/tmp/rm.out 2>&1; rc=$?; took=$(( $(date +%s) - start ))
[ $rc = 0 ] && [ $took -lt 30 ] && ok "a FIFO in place of a decoy does not hang removal (${took}s)" || no "remove rc=$rc took ${took}s: $(cat /tmp/rm.out)"
[ -p /home/alice/.ssh/server_root_key ] && [ -L /home/alice/.aws/credentials.old ] && [ -s /etc/passwd ] && ok "swapped files left alone, /etc/passwd intact" || no "removal touched a swapped file"
[ ! -e /root/notes/x.txt ] && ok "untouched system decoy removed" || no "system decoy not removed"
# the hidden helper has only the rights of whoever runs it
su mallory -c "echo x | $B decoy-file make --days 1 /etc/mallory-was-here" >/dev/null 2>&1
[ ! -e /etc/mallory-was-here ] && ok "decoy-file run by a user cannot write as root" || no "decoy-file wrote into /etc"
echo "== $pass passed, $fail failed"; [ $fail = 0 ]
