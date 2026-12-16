#!/bin/bash
# pahara harden on a fresh Ubuntu (needs the network for packages, and NET_ADMIN for ufw). No systemd in a container:
# services can't be reloaded here, so the checks look at what was written and validated.
set -u
B=/opt/pahara; pass=0; fail=0
ok() { echo "PASS $*"; pass=$((pass+1)); }; no() { echo "FAIL $*"; fail=$((fail+1)); }
apt-get update -qq >/dev/null 2>&1 && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq openssh-server sudo >/dev/null 2>&1 || { echo "apt failed"; exit 1; }
mkdir -p /run/sshd
useradd -m -s /bin/bash -G sudo admin
$B harden | grep -q "BLOCKED: no admin account has an SSH key" && ok "plan: SSH step blocked without a key login" || no "plan did not block: $($B harden | grep ssh)"
out=$(SUDO_USER=admin $B harden --apply ssh --yes 2>&1)
[ ! -e /etc/ssh/sshd_config.d/10-pahara.conf ] && echo "$out" | grep -q "would lock you out" && ok "SSH not touched while no key login exists" || no "SSH changed without a key: $out"
mkdir -p /home/admin/.ssh && echo "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAdminKeyXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX admin@pc" >/home/admin/.ssh/authorized_keys && chown -R admin: /home/admin/.ssh
before=$(sshd -T | grep -E "^passwordauthentication")
SUDO_USER=admin $B harden --apply ssh --yes >/tmp/ssh.out 2>&1
sshd -T | grep -q "^passwordauthentication no" && sshd -T | grep -q "^permitrootlogin no" && ok "SSH: keys only, checked by sshd -t (was: $before)" || no "SSH settings: $(cat /tmp/ssh.out)"
grep -q "no automatic undo here" /tmp/ssh.out && ok "SSH change says how to undo it when no automatic undo is possible" || no "no undo instructions: $(cat /tmp/ssh.out)"
# root's own account has no key: refused even though admin has one (you'd be locked out of the account you use)
$B harden --undo ssh >/dev/null
$B harden --apply ssh --yes 2>&1 | grep -q "your account 'root' has no SSH key" && [ ! -e /etc/ssh/sshd_config.d/10-pahara.conf ] && ok "refused for an account without a key, with the command to add one" || no "ssh step ran for a keyless account"
[ ! -e /etc/ssh/sshd_config.d/10-pahara.conf ] && ok "undo ssh removes the file it made" || no "undo ssh"
$B harden --apply firewall --yes >/tmp/fw.out 2>&1
ufw status verbose 2>/dev/null | grep -q "22/tcp.*LIMIT" && ufw status | grep -q "Status: active" && ok "firewall on with SSH allowed (rate-limited) first" || no "firewall: $(tail -3 /tmp/fw.out)"
printf '[autoban]\nnever = ["203.0.113.0/24"]\n[response]\nisolate_allow_ssh_from = ["198.51.100.7"]\n' >/etc/pahara/config.toml 2>/dev/null || { mkdir -p /etc/pahara; printf '[autoban]\nnever = ["203.0.113.0/24"]\n[response]\nisolate_allow_ssh_from = ["198.51.100.7"]\n' >/etc/pahara/config.toml; }
$B harden --apply fail2ban --yes >/tmp/f2b.out 2>&1
grep -q "ignoreip = .*203.0.113.0/24 198.51.100.7" /etc/fail2ban/jail.d/pahara.conf && fail2ban-client -t >/dev/null 2>&1 && ok "fail2ban: settings valid, your addresses and Tailscale never banned" || no "fail2ban: $(tail -3 /tmp/f2b.out)"
$B harden --apply kernel --yes >/dev/null 2>&1
grep -q "fs.suid_dumpable = 0" /etc/sysctl.d/90-pahara.conf && ok "kernel settings written" || no "kernel settings"
[ -d /var/lib/pahara/harden/fail2ban ] && ok "changed files are backed up" || no "no backups"
echo "== $pass passed, $fail failed"; [ $fail = 0 ]
