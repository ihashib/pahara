#!/bin/bash
# Install the .deb in a clean container, set up without questions, check, remove. No systemd in containers:
# setup is told so, the package scripts cope by themselves.
set -u
pass=0; fail=0
ok() { echo "PASS $*"; pass=$((pass+1)); }; no() { echo "FAIL $*"; fail=$((fail+1)); }
dpkg -i /opt/pkg.deb >/tmp/dpkg.log 2>&1 && ok "dpkg -i" || { no "dpkg -i"; cat /tmp/dpkg.log; }
grep -q "Next: sudo pahara setup" /tmp/dpkg.log && ok "install says what to do next" || no "no next-step message"
id pahara >/dev/null 2>&1 && ok "pahara user created" || no "no pahara user"
[ -f /usr/lib/systemd/system/pahara-analyzer.service ] && ok "units installed" || no "units"
printf 'app-password\n' >/root/pw; chmod 600 /root/pw
pahara setup --yes --no-systemd --to me@example.com --username me@example.com --password-file /root/pw --timezone Asia/Dhaka --hour 1 --isolate-allow 203.0.113.5 >/tmp/setup.log 2>&1
grep -q "settings: written" /tmp/setup.log && ok "setup wrote the settings" || { no "setup"; tail -5 /tmp/setup.log; }
[ "$(stat -c '%a %U %G' /etc/pahara/config.toml)" = "640 root pahara" ] && ok "config 640 root:pahara" || no "config: $(stat -c '%a %U %G' /etc/pahara/config.toml)"
[ "$(stat -c '%a %U' /etc/pahara/secrets.toml)" = "600 root" ] && ok "secrets 600 root" || no "secrets mode"
grep -q app-password /etc/pahara/config.toml && no "password in config.toml" || ok "password only in secrets.toml"
[ -f /var/lib/pahara/base/keys ] && ok "baseline taken" || no "no baseline"
# This bare container has no network, so nftables can't be installed; check-config rightly reports that. Accept
# only that one environmental problem, and fail on any real config problem.
probs=$(pahara check-config | grep -E '^  - ' | grep -v 'nftables (nft) is not installed')
{ pahara check-config | grep -q fine || [ -z "$probs" ]; } && ok "check-config: config valid (only nft missing here)" || no "check-config problems: $probs"
pahara status >/dev/null 2>&1 && ok "status runs" || no "status"
pahara timer-unit | grep -q "OnCalendar=\*-\*-\* 01:00:00 Asia/Dhaka" && ok "schedule" || no "schedule"
grep -q "auditd is not installed" /tmp/setup.log && ok "setup explains what's missing (auditd)" || no "no auditd note"
# a set-up pahara is removed only with the owner's code; setup --remove (recovery code, as the email can't go out
# here) approves the package removal for 10 minutes. Settings stay with a plain remove.
CODE=$(sed -n 's/.*RECOVERY CODE (shown once): \([A-Z0-9-]*\).*/\1/p' /tmp/setup.log)
dpkg -r pahara >/tmp/rm.log 2>&1; dpkg-query -W -f '${Status}' pahara 2>/dev/null | grep -q " installed" && ok "dpkg -r refused without the code" || no "dpkg -r went through without the code"
printf '%s\n' "$CODE" | script -qec "pahara setup --remove" /dev/null >/tmp/off.log 2>&1 && ok "setup --remove with the recovery code" || { no "setup --remove"; tail -5 /tmp/off.log; }
dpkg -r pahara >/tmp/rm.log 2>&1 && ok "dpkg -r after the code" || { no "dpkg -r"; tail -5 /tmp/rm.log; }
[ ! -e /usr/bin/pahara ] && ok "binary removed" || no "binary still there"
[ -f /etc/pahara/config.toml ] && ok "settings kept after removal" || no "settings deleted"
echo "== $pass passed, $fail failed"; [ $fail = 0 ]
