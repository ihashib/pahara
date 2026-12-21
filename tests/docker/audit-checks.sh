#!/bin/bash
# In a throwaway container, as root: baseline, then plant break-in signs and check the audit catches them,
# then check the lockdown and unlock. No network: apt and mail fail fast, which is fine here.
set -u
B=/opt/pahara; pass=0; fail=0
ok() { echo "PASS $*"; pass=$((pass+1)); }; no() { echo "FAIL $*"; fail=$((fail+1)); }
mkdir -p /etc/pahara /root/.ssh
cat >/etc/pahara/config.toml <<'C'
[mail]
username = "me@example.com"
to = ["me@example.com"]
[schedule]
timezone = "Asia/Dhaka"
[response]
isolate_allow_ssh_from = ["203.0.113.5"]
live = "lockdown"
[autoban]
enabled = false
[lockdown]
stop_docker = false
kill_names = ["sleep"]
C
printf 'smtp_password = "x"\n' >/etc/pahara/secrets.toml; chmod 600 /etc/pahara/secrets.toml
echo "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGoodKey me@laptop" >/root/.ssh/authorized_keys
$B audit --accept >/dev/null && ok "baseline taken" || no "baseline"
out=$($B audit --dry-run); echo "$out" | grep -q "^CRITICAL: proven break-in signs (0)" && echo "$out" | grep -q "^NEEDS YOUR CHECK: .*(0)" && ok "clean machine: nothing critical, nothing to check" || { no "clean machine has findings"; echo "$out" | sed -n '/^CRITICAL/,/^WARNINGS/p'; }
# What an ordinary user can do must never be critical (it would let any user lock the machine down).
useradd -m -u 1500 -s /bin/bash mallory
su mallory -c 'mkdir -p ~/.ssh && echo "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMalloryOwnKey mallory@x" > ~/.ssh/authorized_keys && cp /bin/true ~/me && chmod u+s ~/me'
out=$($B audit --dry-run)
echo "$out" | grep -q "^CRITICAL: proven break-in signs (0)" && ok "a user's own key and setuid-to-self are not critical" || { no "user-triggerable critical"; echo "$out" | sed -n '/^CRITICAL/,/^WARNINGS/p'; }
echo "$out" | grep -q "new SSH key on an ordinary account" && echo "$out" | grep -q "setuid/setgid file of an ordinary user" && ok "...but both are reported as warnings" || no "user changes not reported"
$B audit --accept >/dev/null
echo "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEvilKey attacker@evil" >>/root/.ssh/authorized_keys
useradd -o -u 0 -M -s /bin/bash backdoor
echo /tmp/evil.so >/etc/ld.so.preload
chmod u+s /usr/bin/env          # the classic backdoor: setuid root on a package's own program
useradd -o -u " 0" -M -s /usr/sbin/nologin hidden0 2>/dev/null || sed -i '$a hidden0:x: 0:0::/:/usr/sbin/nologin' /etc/passwd
out=$($B audit --dry-run)
echo "$out" | grep -q "setuid-root bit set on a package's file after the package installed it.*: /usr/bin/env" && ok "caught: chmod u+s on /usr/bin/env" || { no "missed chmod u+s"; echo "$out" | grep -i setuid; }
echo "$out" | grep -q "uid 0 account: hidden0" && ok "caught: uid ' 0' with a nologin shell" || no "missed uid ' 0' account"
for want in "new SSH key on an admin account: /root/.ssh/authorized_keys ssh-ed25519 attacker@evil" "uid 0 account: backdoor" "new login user: backdoor" "ld.so.preload is set"; do
  echo "$out" | grep -qF "$want" && ok "caught: $want" || no "missed: $want"
done
echo "$out" | grep -q "AAAAC3NzaC1lZDI1NTE5AAAAIEvilKey" && no "the key body leaked into the report" || ok "key bodies are not in the report"
[ ! -f /var/lib/pahara/LOCKDOWN ] && ok "dry run did not lock down" || no "dry run locked down"
sleep 1000 & SP=$!
CREDENTIALS_DIRECTORY=/nonexistent $B audit >/dev/null 2>&1
[ -f /var/lib/pahara/LOCKDOWN ] && ok "critical finding locked the machine down" || no "no lockdown"
sleep 1; kill -0 $SP 2>/dev/null && no "the listed program still runs" || ok "lockdown stopped the listed program (sleep)"
$B unlock | grep -q "flag cleared" && [ ! -f /var/lib/pahara/LOCKDOWN ] && ok "unlock clears the flag" || no "unlock"
mkdir -p /run/creds; cp /etc/pahara/secrets.toml /run/creds/secrets
CREDENTIALS_DIRECTORY=/run/creds $B --secrets /nonexistent check-config >/dev/null && ok "secrets read from the systemd credential" || no "credential secrets"
$B timer-unit | grep -q "OnCalendar=\*-\*-\* 01:00:00 Asia/Dhaka" && ok "timer: daily 01:00 Asia/Dhaka" || no "timer: $($B timer-unit | grep OnCalendar)"
# --- home watches: an ordinary user tries to add audit rules root loads at boot, to crowd out root's key, and
# to point a watch outside their home. auditctl is a stand-in that records its arguments (no audit here).
useradd -m -s /bin/bash homeattacker; mkdir -p /etc/audit/rules.d /root/.ssh /var/lib/pahara/watch
printf '#!/bin/sh\necho "$*" >>/tmp/auditctl.log\n' >/usr/local/sbin/auditctl; chmod 755 /usr/local/sbin/auditctl
echo k >/root/.ssh/id_ed25519; echo c >/etc/credentials
su homeattacker -c 'mkdir -p ~/.ssh; for i in $(seq 1 300); do echo k >~/.ssh/id_$i; done; echo k >"$HOME/.ssh/id_x
-D"; echo k >"$HOME/.ssh/id_y -e 0"; ln -s /etc ~/.aws'
$B audit >/dev/null 2>&1
R=/etc/audit/rules.d/06-pahara-homes.rules
grep -q "^-w /root/.ssh/id_ed25519 -p r " $R && ok "root's key is watched despite 300 of another user's" || no "root's key missing: $(head -3 $R)"
! grep -qv "^-w \|^#\|^-c$" $R && ok "the rules file holds only watch rules and -c (no -D or -e 0 from a file name)" || no "injected: $(grep -v '^-w \|^#\|^-c$' $R | head -2)"
! grep -q "/etc/credentials" $R && ok "a symlinked folder can't point a watch outside the home" || no "watch outside the home"
[ "$(grep '/home/homeattacker/' $R | grep -c ' -p r ')" -le 40 ] && ok "one account gets at most 40 credential watches" || no "$(grep '/home/homeattacker/' $R | grep -c ' -p r ') credential watches for one account"
echo "== $pass passed, $fail failed"; [ $fail = 0 ]
