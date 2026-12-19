#!/bin/bash
# The workstation profile with a real collector and analyzer: an agent's ordinary work stays quiet, an owner at
# their terminal is noted, the same command from a session no owner's key opened is not, and replay counts the
# same way. Run with --cap-add SYS_PTRACE, as the collector's unit has (other users' /proc/PID/exe).
set -u
B=/opt/pahara; pass=0; fail=0
ok() { echo "PASS $*"; pass=$((pass+1)); }; no() { echo "FAIL $*"; fail=$((fail+1)); }
useradd -r -M -s /usr/sbin/nologin pahara; useradd -m -u 1500 -s /bin/bash dev
mkdir -p /etc/pahara /var/lib/pahara/watch /run/pahara /var/log/audit /out /home/dev/proj
chown dev /home/dev/proj
cat >/etc/pahara/config.toml <<'C'
profile = "workstation"
[mail]
username = "me@example.com"
to = ["me@example.com"]
[[owner]]
user = "dev"
C
chmod 644 /etc/pahara/config.toml; touch /var/log/audit/audit.log
chown -R pahara /var/lib/pahara/watch /out /run/pahara
setpriv --reuid=pahara --regid=pahara --clear-groups $B analyzer --outbox /out >/tmp/analyzer.log 2>&1 &
sleep 2; $B collector --tick 1 >/tmp/collector.log 2>&1 &
sleep 6
EV=/var/lib/pahara/watch/events.log
A=/var/log/audit/audit.log
n=100
rec() { # pid ppid auid ses tty exe args...
  local pid=$1 ppid=$2 auid=$3 ses=$4 tty=$5 exe=$6; shift 6; n=$((n+1))
  local args="argc=$#" i=0
  for a in "$@"; do args="$args a$i=\"$a\""; i=$((i+1)); done
  # everything here runs as dev; auid is the login uid (4294967295: none)
  printf 'type=SYSCALL msg=audit(1700000000.1:%s): arch=c000003e syscall=59 success=yes exit=0 ppid=%s pid=%s auid=%s uid=1500 euid=1500 ses=%s comm="x" exe="%s" tty=%s key="exec"\ntype=EXECVE msg=audit(1700000000.1:%s): %s\ntype=EOE msg=audit(1700000000.1:%s):\n' \
    "$n" "$ppid" "$pid" "$auid" "$ses" "$exe" "$tty" "$n" "$args" "$n" >>$A
}
alerts() { grep -c ALERT $EV 2>/dev/null || true; }

# --- an agent started in a project: its ordinary work is logged, never emailed
mkdir -p /opt/bin; cp /bin/bash /opt/bin/claude
su dev -c 'cd /home/dev/proj && /opt/bin/claude -c "sleep 300 & wait"' >/dev/null 2>&1 &
sleep 2; AP=$(pgrep -x claude | head -1); KID=$(pgrep -P "$AP" sleep | head -1)
before=$(alerts)
rec "$KID" "$AP" 4294967295 4294967295 "(none)" /usr/bin/cargo cargo test -q
rec "$KID" "$AP" 4294967295 4294967295 "(none)" /usr/bin/chmod chmod u+s target/debug/tool
sleep 4
grep -q "claude\[$AP\].*cargo test" /var/lib/pahara/watch/agents.log 2>/dev/null && ok "an agent's commands are logged, with the agent" || no "agents.log: $(tail -2 /var/lib/pahara/watch/agents.log 2>&1)"
[ "$(alerts)" = "$before" ] && ok "an agent's ordinary work and guesses send no email" || no "agent work alerted: $(grep ALERT $EV | tail -2)"
$B agents | grep -qE "claude \(pid $AP\) +/home/dev/proj" && ok "pahara agents shows the agent and its workspace" || no "pahara agents: $($B agents | head -3)"
kill "$AP" "$KID" 2>/dev/null

# --- the owner at a terminal: a guess is a note; from a session no owner's key opened: an alert
before=$(alerts)
rec 501 500 1500 5 pts0 /usr/bin/rm rm /var/log/app.log
sleep 3
[ "$(alerts)" = "$before" ] && grep -q "owner at their terminal" $EV && ok "owner at their terminal: noted, not emailed" || no "owner guess: $(tail -2 $EV)"
printf "type=USER_LOGIN msg=audit(1700000001.1:900): pid=9 uid=0 auid=1500 ses=6 msg='op=login acct=\"dev\" exe=\"/usr/sbin/sshd\" hostname=? addr=203.0.113.9 terminal=ssh res=success'\n" >>$A
rec 502 500 1500 6 pts1 /usr/bin/rm rm /var/log/app.log
sleep 3
[ "$(alerts)" -gt "$before" ] && ok "same command from a session no owner's key opened: emailed" || no "untrusted session was quiet: $(tail -2 $EV)"

# --- the owner's program in a temp folder: a note on a workstation
cp /usr/bin/sleep /tmp/runner; chmod 755 /tmp/runner
su dev -c '/tmp/runner 120 &' >/dev/null 2>&1
sleep 4
grep "TEMP FOLDER" $EV | grep -q runner && ! grep "ALERT" $EV | grep -q "TEMP FOLDER.*runner" && ok "owner's temp-folder program: noted, not emailed" || no "temp program: $(grep runner $EV | tail -1)"
pkill -f /tmp/runner

# --- replay: the same owner command, judged by each profile
rec 503 500 1500 7 pts0 /usr/bin/rm rm /var/log/app.log
tail -3 $A >/tmp/one.log
$B replay --audit /tmp/one.log --profile workstation | grep -q "Emailed alerts: 0" && ok "replay as a workstation: noted" || no "replay workstation: $($B replay --audit /tmp/one.log --profile workstation | head -3)"
$B replay --audit /tmp/one.log --profile server | grep -q "Emailed alerts: 1" && ok "replay as a server: emailed" || no "replay server: $($B replay --audit /tmp/one.log --profile server | head -3)"

echo "== $pass passed, $fail failed"; [ $fail = 0 ] || { echo "--- analyzer"; tail -5 /tmp/analyzer.log; echo "--- events"; tail -8 $EV; exit 1; }
