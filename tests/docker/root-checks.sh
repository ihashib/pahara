#!/bin/bash
# Run inside a throwaway container as root: what the agent does when it really is root.
set -u
B=/opt/pahara; pass=0; fail=0
ok() { echo "PASS $*"; pass=$((pass+1)); }; no() { echo "FAIL $*"; fail=$((fail+1)); }
cat >/tmp/server-audit.conf <<'C'
SMTP_URL="smtps://smtp.gmail.com:465"
SMTP_USER='me@example.com'
SMTP_PASS='s3cret'
MAIL_TO="me@example.com"
AUDIT_TZ="Asia/Dhaka"
ISOLATE_ALLOW_SSH_FROM="203.0.113.5"
C
# this container has no nftables: migrate writes the files and names that problem (exit 1)
$B migrate --from /tmp/server-audit.conf --to /etc/pahara >/tmp/migrate.out 2>&1
grep -q "Wrote /etc/pahara/config.toml" /tmp/migrate.out && grep -q "nftables (nft) is not installed" /tmp/migrate.out && ok "migrate as root (and it names the missing nftables)" || no "migrate as root: $(cat /tmp/migrate.out)"
# no nftables in this container: no bans, lockdown instead of isolation (check-config requires nft for those)
sed -i 's/^live = "isolate"/live = "lockdown"/; /^\[autoban\]/,/^\[/ s/^enabled = true/enabled = false/' /etc/pahara/config.toml
[ "$(stat -c '%a %U' /etc/pahara/secrets.toml)" = "600 root" ] && ok "secrets.toml 600 root" || no "secrets mode/owner: $(stat -c '%a %U' /etc/pahara/secrets.toml)"
[ "$(stat -c '%a' /etc/pahara/config.toml)" = "640" ] && ok "config.toml 640" || no "config mode"
$B check-config >/dev/null && ok "check-config passes with root-owned secrets" || no "check-config"
chown 1000 /etc/pahara/secrets.toml
$B check-config | grep -q "not owned by root" && ok "secrets owned by another user are refused when running as root" || no "foreign-owned secrets accepted"
chown root /etc/pahara/secrets.toml
useradd -u 1000 -M tester 2>/dev/null
setpriv --reuid=1000 --regid=1000 --clear-groups $B check-config 2>&1 | grep -qi "permission denied" && ok "a normal user cannot read the secrets" || no "normal user read secrets"
mkdir -p /run/creds && printf 'from-systemd\n' >/run/creds/smtp_password && chmod 600 /run/creds/smtp_password
CREDENTIALS_DIRECTORY=/run/creds $B --secrets /nonexistent check-config >/dev/null && ok "systemd credential directory is used" || no "credential directory"
echo "== $pass passed, $fail failed"; [ $fail = 0 ]
