#!/bin/bash
# Red team: a fully compromised analyzer (code running as the pahara uid) tries to turn the root responder into a
# way to kill arbitrary root processes or write outside its evidence dir; an unprivileged user feeds the root
# collector hostile /proc data and floods it. pahara must refuse the dangerous requests and survive the rest.
# Needs its own network for apt (python3, to frame unix-socket requests) and SYS_PTRACE + NET_ADMIN like the units.
set -u
B=/opt/pahara; pass=0; fail=0
ok() { echo "PASS $*"; pass=$((pass+1)); }; no() { echo "FAIL $*"; fail=$((fail+1)); }
apt-get update -qq >/dev/null 2>&1 && apt-get install -y -qq python3 nftables iproute2 procps >/dev/null 2>&1 || { echo "apt failed"; exit 1; }
useradd -r -M -s /usr/sbin/nologin pahara; useradd -u 1001 -m -s /bin/bash evil
PU=$(id -u pahara)
mkdir -p /etc/pahara /var/lib/pahara/watch /run/pahara /run/pahara-responder /var/log/audit
cat >/etc/pahara/config.toml <<C
[mail]
username = "me@example.com"
to = ["me@example.com"]
[autoban]
enabled = true
web_logs = ["/var/log/web.log"]
web_hits = 3
hours = 24
[lockdown]
stop_docker = false
kill_names = ["evil-daemon"]
C
chmod 644 /etc/pahara/config.toml; touch /var/log/audit/audit.log /var/log/web.log; chown pahara /var/log/web.log
chown -R pahara /var/lib/pahara/watch /run/pahara; chgrp pahara /var/lib/pahara /run/pahara-responder; chmod 750 /var/lib/pahara /run/pahara-responder
$B responder --allow-user pahara >/tmp/responder.log 2>&1 &
setpriv --reuid=pahara --regid=pahara --clear-groups $B analyzer >/tmp/analyzer.log 2>&1 &
sleep 2; $B collector --tick 1 >/tmp/collector.log 2>&1 & CP=$!
sleep 6
SOCK=/run/pahara-responder/responder.sock
alive() { kill -0 "$1" 2>/dev/null; }
rss() { awk '/VmRSS/{print $2}' /proc/"$1"/status 2>/dev/null; }
st() { awk '{print $3}' /proc/"$1"/stat 2>/dev/null; }
# send a framed request as the given user; prints the reply text
req() { local user=$1 json=$2
  setpriv --reuid="$user" --regid="$user" --clear-groups python3 - "$SOCK" "$json" <<'PY' 2>/dev/null
import socket,struct,sys,json
s=socket.socket(socket.AF_UNIX); s.settimeout(8)
try: s.connect(sys.argv[1])
except Exception as e: print("CONNECT-REFUSED",e); sys.exit(0)
b=sys.argv[2].encode(); s.sendall(struct.pack(">I",len(b))+b)
try:
    n=struct.unpack(">I",s.recv(4))[0]; print(s.recv(n).decode(errors="replace"))
except Exception as e: print("NO-REPLY",e)
PY
}

echo "== responder abuse, as the pahara uid (a compromised analyzer)"
# a root process the attacker wants killed
sleep 600 & VICTIM=$!
r=$(req pahara "{\"do\":\"freeze\",\"agent_pid\":$VICTIM,\"pid\":$VICTIM}")
alive $VICTIM && [ "$(st $VICTIM)" != T ] && ok "freeze of a non-agent root process refused ($r)" || no "a root process was frozen/killed: $r"
r=$(req pahara '{"do":"freeze","agent_pid":1,"pid":1}')
[ "$(st 1)" != T ] && ok "freeze of init refused ($r)" || no "init was frozen"
r=$(req pahara "{\"do\":\"end_session\",\"pid\":$VICTIM,\"exe\":\"/usr/bin/sleep\"}")
alive $VICTIM && echo "$r" | grep -qi "off\|not" && ok "end_session refused (off by default): $r" || no "end_session acted: $r"
r=$(req pahara '{"do":"evidence","pid":1}')
EVT=$(ls -t /var/lib/pahara/evidence/*.tar.gz 2>/dev/null | head -1)
[ -n "$EVT" ] && ! tar -tzf "$EVT" | grep -qE '(^|/)\.\./|^/' && tar -tzf "$EVT" | grep -q 'files/.*%' && ok "evidence archive flattens paths, no traversal or absolute names" || no "evidence layout: $(tar -tzf "$EVT" 2>&1 | grep -E '\.\.|^/|files/' | head -3)"
[ -e /tmp/pwned ] || [ -e /pwned ] && no "evidence wrote outside its dir" || ok "evidence wrote nothing outside its dir"
# oversized and garbage requests must not crash or hang the responder
req pahara "{\"do\":\"ban\",\"ip\":\"1.2.3.4\",\"reason\":\"$(head -c 200000 </dev/zero | tr '\0' A)\"}" >/dev/null
req pahara "$(head -c 100000 </dev/zero | tr '\0' '{')" >/dev/null
req pahara '{"do":"nonsense"}' >/dev/null
sleep 1; pgrep -f "pahara responder" >/dev/null && ok "responder survived oversized and garbage requests" || no "responder died: $(tail -3 /tmp/responder.log)"
# a user who is neither root nor the analyzer cannot even connect (socket is root:pahara 0660)
r=$(req evil '{"do":"lockdown","reason":"x"}')
echo "$r" | grep -q "CONNECT-REFUSED" && ok "a third user cannot reach the responder socket" || no "evil reached the responder: $r"
kill $VICTIM 2>/dev/null

echo "== the root collector facing hostile /proc from an unprivileged user"
cbase=$(rss $CP)
# a process whose comm is all parens, invalid-utf8 argv, a giant environ, one named sshd, a deleted exe
su evil -c '
  cp /usr/bin/sleep /tmp/")))))))))))))" 2>/dev/null; exec -a ")))))))))))))" /tmp/")))))))))))))" 300 &
  cp /usr/bin/sleep /tmp/sshd; /tmp/sshd 300 &
  cp /usr/bin/sleep /tmp/ev; ( CLAUDECODE=1 BIG=$(head -c 300000 </dev/zero | tr "\0" x) /tmp/ev 300 ) &
  cp /usr/bin/sleep /tmp/gone; /tmp/gone 300 & sleep 1; rm -f /tmp/gone
  printf "\xff\xfe bad argv" >/tmp/a; cp /usr/bin/sleep /tmp/badargv; exec -a "$(printf \\xff\\xfe)" /tmp/badargv 300 &
' 2>/dev/null
sleep 8
alive $CP && ok "collector survived hostile /proc (comm, argv, huge environ, fake sshd, deleted exe)" || no "collector died: $(tail -5 /tmp/collector.log)"
# CPU: the collector must not be spinning after the burst
c1=$(awk '{print $14+$15}' /proc/$CP/stat); sleep 3; c2=$(awk '{print $14+$15}' /proc/$CP/stat)
[ "$((c2-c1))" -lt 250 ] && ok "collector not spinning on hostile /proc ($((c2-c1)) ticks/3s)" || no "collector busy-looping: $((c2-c1)) ticks/3s"

echo "== flood: 5000 execs and giant audit records"
A=/var/log/audit/audit.log
abase=$(rss $(pgrep -f 'pahara analyzer'))
su evil -c 'for i in $(seq 1 5000); do /bin/true; done'
# a single 5 MB argument and 20000 tiny records straight into the log the collector tails
{ printf 'type=SYSCALL msg=audit(1.0:1): arch=c000003e syscall=59 success=yes pid=9 ppid=1 auid=1001 uid=1001 exe="/bin/x" key="exec"\n'
  printf 'type=EXECVE msg=audit(1.0:1): argc=1 a0="'; head -c 5000000 </dev/zero | tr '\0' A; printf '"\ntype=PROCTITLE msg=audit(1.0:1):\n'
  for i in $(seq 1 20000); do printf 'type=SYSCALL msg=audit(1.0:%s): arch=c000003e syscall=59 success=yes pid=%s ppid=1 auid=1001 uid=1001 exe="/bin/true" key="exec"\ntype=PROCTITLE msg=audit(1.0:%s):\n' "$i" "$i" "$i"; done
} >>$A
sleep 10
AP=$(pgrep -f 'pahara analyzer' | head -1)
alive "$AP" && ok "analyzer survived the flood (RSS ${abase}k -> $(rss $AP)k)" || no "analyzer died in the flood: $(tail -5 /tmp/analyzer.log)"
[ "$(rss $AP)" -lt 300000 ] && ok "analyzer memory stayed bounded under the flood (<300 MB)" || no "analyzer grew to $(rss $AP)k"
alive $CP && [ "$(rss $CP)" -lt 300000 ] && ok "collector memory stayed bounded (<300 MB)" || no "collector: alive=$(alive $CP && echo y) rss=$(rss $CP)k"

echo "== DDoS: a storm of attacks from thousands of spoofed addresses"
AP=$(pgrep -f 'pahara analyzer' | head -1); abase=$(rss "$AP")
# a few real probes first, to prove autoban is engaged before the storm
for i in 1 2 3; do echo "203.0.113.9 - - [20/Dec/2026:10:00:00 +0000] \"GET /.env HTTP/1.1\" 404 0" >>/var/log/web.log; done
waitfor() { local n=$1; shift; for _ in $(seq "$n"); do "$@" && return 0; sleep 1; done; return 1; }
waitfor 25 bash -c "nft list set inet pahara webban4 2>/dev/null | grep -q 203.0.113.9" && ok "autoban engaged (203.0.113.9 banned on 3 probes)" || no "autoban not working, DDoS ban test would be vacuous: $(tail -3 /tmp/analyzer.log)"
t0=$(date +%s)
# 20000 web probes from 20000 distinct addresses (ban-set growth), plus failed-SSH and firewall-block storms
python3 - <<'PY' >>/var/log/web.log
for i in range(20000):
    ip=f"198.51.{i//256%256}.{i%256}"
    for _ in range(3): print(f'{ip} - - [20/Dec/2026:10:00:00 +0000] "GET /.env HTTP/1.1" 404 0')
PY
for i in $(seq 1 4000); do printf 'type=SYSCALL msg=audit(2.0:%s): arch=c000003e syscall=42 success=yes pid=%s auid=1001 uid=1001 exe="/bin/nc" key="exec"\ntype=PROCTITLE msg=audit(2.0:%s):\n' "$i" "$i" "$i"; done >>/var/log/audit/audit.log
sleep 25
alive "$AP" && ok "analyzer survived the DDoS (RSS ${abase}k -> $(rss $AP)k)" || no "analyzer died in the DDoS: $(tail -4 /tmp/analyzer.log)"
alive "$CP" && ok "collector survived the DDoS" || no "collector died in the DDoS"
pgrep -f 'pahara responder' >/dev/null && ok "responder survived the DDoS" || no "responder died: $(tail -4 /tmp/responder.log)"
[ "$(rss $AP)" -lt 400000 ] && ok "analyzer memory bounded under 20k distinct attackers (<400 MB, $(rss $AP)k)" || no "analyzer grew to $(rss $AP)k"
# the ban budget (60/min) must hold: the nft set can't balloon to one element per attacker in seconds
nb=$(nft list set inet pahara webban4 2>/dev/null | grep -o '198\.51\.' | wc -l)
[ "$nb" -gt 0 ] && [ "$nb" -lt 2000 ] && ok "ban rate held: $nb web bans in ~25s, not one per spoofed address at once" || no "$nb bans placed in ~25s (0 = autoban stalled, >2000 = budget bypassed)"
# and pahara still answers: a normal status works during the storm
timeout 20 $B --config /etc/pahara/config.toml bans >/dev/null 2>&1 && ok "pahara still responsive during the DDoS" || no "pahara unresponsive during the DDoS"
dur=$(( $(date +%s) - t0 ))
echo "   (DDoS phase ${dur}s)"

echo "== $pass passed, $fail failed"; [ $fail = 0 ] || { echo "--- responder"; tail -4 /tmp/responder.log; echo "--- analyzer"; tail -4 /tmp/analyzer.log; echo "--- collector"; tail -4 /tmp/collector.log; exit 1; }
