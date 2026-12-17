#!/bin/bash
# Real-machine test of pahara, with dialog screens (whiptail). Each step says what it does; Continue or Skip.
#
#   sudo bash beta-checks.sh /path/to/pahara_*.deb     run (or carry on after the restart it asks for)
#   sudo bash beta-checks.sh --cleanup                 remove pahara and the test accounts (results kept in /root)
#
# Run it on the machine's console (the provider's web console keeps working when the network is cut).
set -u
DEB=${1:-}
ST=/var/lib/pahara-beta
T=" pahara test "
RES=$ST/results
LOG=$ST/log

[ "$(id -u)" = 0 ] || { echo "run as root: sudo bash $0 $DEB"; exit 1; }
command -v whiptail >/dev/null || { echo "installing whiptail..."; apt-get install -y -qq whiptail >/dev/null || exit 1; }
mkdir -p "$ST"; chmod 700 "$ST"; touch "$RES" "$LOG"

# ---------- screens ----------
H=20; WD=74
BUSY_PID=
# The "working" box: redrawn every 2 s with the time taken, so it stays on screen while the work runs (a plain
# whiptail infobox is wiped on many terminals as soon as it exits). Every other screen stops it first.
busy() {
  stop_busy
  ( local s=$SECONDS
    while :; do
      TERM=ansi whiptail --title "$T" --infobox "$1

Working... $((SECONDS - s)) s" 10 $WD >/dev/tty 2>&1
      sleep 2
    done ) &
  BUSY_PID=$!
}
stop_busy() { [ -n "$BUSY_PID" ] && { kill "$BUSY_PID" 2>/dev/null; wait "$BUSY_PID" 2>/dev/null; BUSY_PID=; }; return 0; }
trap stop_busy EXIT
msg()   { stop_busy; whiptail --title "$T" --msgbox "$1" $H $WD </dev/tty >/dev/tty 2>&1; }
yesno() { stop_busy; whiptail --title "$T" --yes-button "${2:-Yes}" --no-button "${3:-No}" --yesno "$1" $H $WD </dev/tty >/dev/tty 2>&1; }
input() { stop_busy; whiptail --title "$T" --inputbox "$1" 12 $WD "${2:-}" 3>&1 1>/dev/tty 2>&3 </dev/tty; }
# A step: what it does, then Continue (0) or Skip (1). Esc stops the test.
step()  {
  stop_busy
  whiptail --title "$T" --yes-button "Continue" --no-button "Skip" --yesno "STEP $1: $2

$3" $H $WD </dev/tty >/dev/tty 2>&1
  local r=$?; [ $r = 255 ] && { clear; echo "Stopped. Carry on: sudo bash $0 $DEB"; exit 0; }
  return $r
}
seen()  { yesno "$1" "Yes" "No"; }

pass() { echo "PASS $*" >>"$RES"; }
fail() { echo "FAIL $*" >>"$RES"; }
skip() { echo "SKIP $*" >>"$RES"; }
waitfor() { local n=$1; shift; for _ in $(seq "$n"); do "$@" && return 0; sleep 1; done; return 1; }
isolated() { nft list table inet pahara_isolate >/dev/null 2>&1; }
locked() { [ -e /var/lib/pahara/LOCKDOWN ]; }
alerts_has() { pahara alerts -n 200 --all 2>/dev/null | grep -qF -- "$1"; }
phase() { cat "$ST/phase" 2>/dev/null || echo start; }
set_phase() { echo "$1" >"$ST/phase"; }
decoy() { sed -n 's/^pahara-decoy1 \([0-9]* \)\{0,1\}//p' /var/lib/pahara/decoys | head -1; }
# shellcheck disable=SC1091
[ -f "$ST/answers" ] && . "$ST/answers"

# Settings for one step: what the watch does (live), lockdown kill patterns, and the way in while isolated.
cfg() {
  cat >/etc/pahara/config.toml <<EOF
[mail]
smtp_url = "$SMTP_URL"
username = "$SMTP_USER"
to = ["$MAIL_TO"]
[response]
on_critical = "email"
live = "$1"
isolate_allow_ssh_from = [$3]
[lockdown]
stop_docker = false
kill_names = []
kill_patterns = [$2]
EOF
  chown root:pahara /etc/pahara/config.toml; chmod 640 /etc/pahara/config.toml
  pahara check-config >>"$LOG" 2>&1
  systemctl restart pahara-responder pahara-analyzer pahara-collector
  sleep 8
}
allow() { [ -n "${HOST_IP:-}" ] && echo "\"$HOST_IP\""; }

# The test's own accounts. Two have root's id (uid 0): userdel refuses those while any root process runs, so -f
# (they have no home, and their group is root's: nothing else is removed). Then check each is gone.
drop_accounts() {
  local u left=""
  for u in "$@"; do
    id "$u" >/dev/null 2>&1 || continue
    userdel -f "$u" >>"$LOG" 2>&1
    getent passwd "$u" >/dev/null && left="$left $u"
  done
  [ -z "$left" ] || { echo "FAIL test accounts not removed:$left (sudo userdel -f$left)" >>"$RES"; return 1; }
}

# ---------- clean-up: the test's accounts, then pahara (results and records are kept in /root) ----------
cleanup() {
  stop_busy
  drop_accounts pahtoor pahbeta pahroot2
  # pahara's files left without its package: put the package back so its purge removes them properly
  if ! command -v pahara >/dev/null && [ -f "$DEB" ] && { [ -e /etc/pahara ] || [ -e /var/lib/pahara ] || id pahara >/dev/null 2>&1; }; then
    dpkg -i "$DEB" >>"$LOG" 2>&1
  fi
  if command -v pahara >/dev/null; then
    clear
    echo "pahara purge: type the code it emails you (or the recovery code)."
    echo
    pahara purge --yes
    echo; read -r -p "Press Enter to go on." _ </dev/tty
  fi
  if [ -d "$ST" ] && [ -n "$(ls -A "$ST")" ]; then
    out=/root/pahara-test-$(date +%Y%m%d-%H%M%S)
    mv "$ST" "$out" && chmod 700 "$out" && echo "test results kept: $out"
  fi
  rm -rf "$ST"
}
leftovers() {
  for u in pahtoor pahbeta pahroot2; do id "$u" >/dev/null 2>&1 && return 0; done
  [ -e /etc/pahara ] || [ -e /var/lib/pahara ] || id pahara >/dev/null 2>&1 || command -v pahara >/dev/null
}
if [ "$DEB" = --cleanup ]; then
  yesno "Remove pahara and the test accounts?

pahara purge asks for the code it emails you.
Kept in /root: pahara's records and the test results." "Remove" "Cancel" || exit 0
  cleanup; clear; echo "Done."; exit 0
fi

show_results() {
  local p f s; p=$(grep -c '^PASS' "$RES"); f=$(grep -c '^FAIL' "$RES"); s=$(grep -c '^SKIP' "$RES")
  { echo "$p passed, $f failed, $s skipped"; echo; cat "$RES"; } >"$ST/summary"
  stop_busy
  whiptail --title "$T" --scrolltext --textbox "$ST/summary" $H $WD </dev/tty >/dev/tty 2>&1
}

# ---------- before the restart ----------
if [ "$(phase)" = start ]; then
  msg "Installs pahara, sets off each response on purpose, checks the result.

5 steps. Each one says what it does: Continue or Skip.
Esc stops; run again to carry on.

You need: this console and an email account pahara can send from
(Gmail: an app password). Step 4 needs a restart."

  if leftovers; then
    yesno "Found pahara or test accounts from an earlier run.

Remove them first? (pahara purge asks for the code it emails you;
records and old results are kept in /root)" "Remove" "Stop" || exit 0
    cleanup; mkdir -p "$ST"; chmod 700 "$ST"; touch "$RES" "$LOG"
  fi
  [ -f "$DEB" ] || { clear; echo "give the .deb: sudo bash $0 /path/to/pahara_*.deb"; exit 1; }

  if [ -n "$(docker ps -q 2>/dev/null)" ] || ss -ltnH | grep -qvE ' (127\.|\[::1\]|0\.0\.0\.0:22 |\[::\]:22 )'; then
    yesno "This machine runs containers or public services.

Step 4 cuts the network until a restart: websites, containers,
code-server. SSH and this console keep working. You can skip it." "Go on" "Stop" || exit 0
  fi

  guess=$(who am i 2>/dev/null | sed -n 's/.*(\([0-9a-f.:]*\)).*/\1/p')
  HOST_IP=$(input "Your public IP (optional)

SSH from it keeps working during step 4.
Empty if you use Tailscale." "$guess") || exit 0
  SMTP_URL=$(input "Mail server" "smtps://smtp.gmail.com:465") || exit 0
  SMTP_USER=$(input "Email login (sends the alerts)" "") || exit 0
  MAIL_TO=$(input "Send alerts to" "$SMTP_USER") || exit 0
  # (a web console often can't paste: the password may be put in this root-only file beforehand, from SSH)
  if [ -s /root/pahara-smtp-password ]; then
    pw=$(tr -d ' \n' </root/pahara-smtp-password); rm -f /root/pahara-smtp-password
  else
    pw=$(input "App password (shown as you type; spaces don't matter)" "") || exit 0
    clear
  fi
  printf 'HOST_IP=%q\nSMTP_URL=%q\nSMTP_USER=%q\nMAIL_TO=%q\n' "$HOST_IP" "$SMTP_URL" "$SMTP_USER" "$MAIL_TO" >"$ST/answers"
  : >"$RES"

  # ----- 1: install
  if step "1 of 5" "Install" "Installs auditd and nftables if missing, then pahara,
and runs setup in email-only mode (it reports, does not act).
Adds test account pahtoor (uid 0, no login; removed at the end).

Changes: packages, pahara, 4 decoy files in /root.
Stops: nothing. A failed setup undoes itself."; then
    busy "Installing and running setup (a few minutes)"
    id pahtoor >/dev/null 2>&1 || useradd -o -u 0 -g 0 -M -N -s /usr/sbin/nologin pahtoor
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq nftables auditd >>"$LOG" 2>&1 && pass "nftables and auditd installed" || fail "apt-get install"
    dpkg -i "$DEB" >>"$LOG" 2>&1 && pass "dpkg -i" || { fail "dpkg -i"; msg "Install failed. See $LOG"; exit 1; }
    umask 077; printf '%s\n' "$pw" >"$ST/pw"; unset pw
    if pahara setup --yes --smtp-url "$SMTP_URL" --to "$MAIL_TO" --username "$SMTP_USER" --password-file "$ST/pw" \
        --live email ${HOST_IP:+--isolate-allow "$HOST_IP"} >"$ST/setup.log" 2>&1; then
      pass "setup"
    else
      rm -f "$ST/pw"; fail "setup (nothing was installed)"
      tail -12 "$ST/setup.log" >"$ST/why"
      stop_busy; whiptail --title "$T" --scrolltext --textbox "$ST/why" $H $WD </dev/tty >/dev/tty 2>&1
      msg "Setup failed and undid everything. Fix it and run again."
      exit 1
    fi
    rm -f "$ST/pw"
    code=$(sed -n 's/.*RECOVERY CODE (shown once): \([A-Z0-9-]*\).*/\1/p' "$ST/setup.log")
    [ -n "$code" ] && msg "Recovery code (shown once):

    $code

Removes pahara if email stops working. Keep it off this machine."
    busy "Checking the install"
    for u in pahara-collector pahara-analyzer pahara-responder; do
      systemctl is-active --quiet "$u" && pass "$u running" || fail "$u not running"
    done
    [ -n "$(decoy)" ] && pass "decoys placed" || fail "no decoys"
    cfg email "" "$(allow)"
    alerts_has "this machine has a second root account" && pass "existing uid-0 account noticed, not acted on" || fail "no note about the existing uid-0 account"
    seen "Did the 'pahara is set up' email arrive? (check spam)" && pass "setup email arrived" || fail "setup email did not arrive"
  else
    skip "install (and everything after it)"; show_results; exit 0
  fi

  # ----- 2: false alarms
  if step "2 of 5" "False alarms" "Switches to isolate mode, then searches /root with grep
and adds test user pahbeta. Neither should set it off.

Stops: nothing. If it isolates by mistake, it is lifted at once."; then
    busy "Searching /root, adding a user, watching (30 s)"
    cfg isolate "" "$(allow)"
    grep -r pahara-beta-nothing /root >/dev/null 2>&1
    sleep 15
    isolated && { fail "sudo grep -r /root isolated the machine"; pahara release >>"$LOG" 2>&1; } || pass "sudo grep -r /root: not isolated"
    alerts_has "search or copy tool" && pass "... but reported as an alert" || fail "no alert for the decoy read by grep"
    useradd -M -N -s /usr/sbin/nologin pahbeta && sleep 10
    isolated && { fail "useradd isolated the machine"; pahara release >>"$LOG" 2>&1; } || pass "useradd with an old uid-0 account: no response"
  else skip "false alarms"; fi

  # ----- 3: lockdown
  if step "3 of 5" "Lockdown" "Switches to lockdown mode with kill pattern 'sshd', starts a
dummy process with 'sshd' in its name, opens a decoy.

Expected: dummy killed, real SSH kept.
Stops: nothing else. You will open a new SSH session to check."; then
    busy "Opening a decoy, waiting for the lockdown"
    bash -c 'exec -a pahara-beta-sshd-victim sleep 9999' & victim=$!
    cfg lockdown '"sshd"' "$(allow)"
    pahara check-config | grep -q "also matches SSH" && pass "check-config warns the pattern matches SSH" || fail "no check-config warning for the pattern"
    cat "$(decoy)" >/dev/null
    waitfor 30 locked && pass "decoy opened by cat: lockdown" || fail "no lockdown after cat of a decoy"
    sleep 3
    kill -0 $victim 2>/dev/null && fail "the matching process was not killed" || pass "the matching process was killed"
    { systemctl is-active --quiet ssh || systemctl is-active --quiet ssh.socket; } && pgrep -x sshd >/dev/null \
      && pass "sshd still running" || fail "sshd was stopped"
    seen "Check the 'BREAK-IN SIGN: decoy file opened (locked down)' email.

Does it name the dummy it killed and the sshd processes it
spared, and say SSH is up?" && pass "the lockdown email is right" || fail "the lockdown email"
    seen "Open a new SSH session to this machine from your computer.

Did it work?" && pass "new SSH login during lockdown" || fail "new SSH login during lockdown"
    pahara unlock >>"$LOG" 2>&1 && ! locked && pass "unlock" || fail "unlock"
  else skip "lockdown"; fi

  # ----- 4: isolation
  if step "4 of 5" "Isolation (needs a restart)" "Switches to isolate mode and opens a decoy.

Expected: network cut, except Tailscale SSH and
SSH from ${HOST_IP:-(no address given)}.
The alert email still goes out.

Stops until restart: websites, containers, code-server, tunnels.
This console keeps working. Then restart and run this again."; then
    busy "Opening a decoy, checking the isolation (about a minute)"
    cfg isolate "" "$(allow)"
    cat "$(decoy)" >/dev/null
    waitfor 30 isolated && pass "decoy opened by cat: isolated" || fail "not isolated after cat of a decoy"
    [ -e /var/lib/pahara/ISOLATED ] && pass "ISOLATED flag written" || fail "no ISOLATED flag"
    timeout 8 bash -c 'exec 3<>/dev/tcp/1.1.1.1/443' 2>/dev/null && fail "root reaches the internet while isolated" || pass "internet cut off for root"
    timeout 8 setpriv --reuid=pahara --regid=pahara --clear-groups bash -c 'exec 3<>/dev/tcp/1.1.1.1/443' 2>/dev/null \
      && fail "the analyzer's user reaches port 443 (not an alert port)" || pass "analyzer's user: only alert ports"
    h=${SMTP_URL#*://}; p=${h##*:}; h=${h%%:*}
    timeout 10 setpriv --reuid=pahara --regid=pahara --clear-groups bash -c "exec 3<>/dev/tcp/$h/$p" 2>/dev/null \
      && pass "analyzer's user reaches the email server while isolated" || fail "analyzer's user can't reach $h:$p"
    seen "Did the 'BREAK-IN SIGN: decoy file opened (network cut)' email arrive?" && pass "break-in email during isolation" || fail "break-in email during isolation"
    if [ -n "${HOST_IP:-}" ]; then
      seen "Open a new SSH session from $HOST_IP.

Did it work?" && pass "SSH from the listed address while isolated" || fail "SSH from the listed address while isolated"
    fi
    set_phase after-restart
    msg "Restart now:  sudo reboot

Then log in here and run:
  sudo bash $0 $DEB"
    clear; echo "Restart now: sudo reboot   (then: sudo bash $0 $DEB)"; exit 0
  else
    skip "isolation and the restart"
    set_phase no-restart
  fi
fi

# ---------- after the restart (or without one) ----------
if [ "$(phase)" = after-restart ]; then
  busy "Checking the restart ended the isolation (up to 90 s)"
  waitfor 90 bash -c '! nft list table inet pahara_isolate >/dev/null 2>&1 && [ ! -e /var/lib/pahara/ISOLATED ]' \
    && pass "the restart ended the isolation" || fail "still isolated after the restart"
  { journalctl -u pahara-responder -b --no-pager; journalctl -t pahara-responder -b --no-pager; } 2>/dev/null | grep -q "restarted since it began" \
    && pass "the responder logged why" || fail "no 'restarted since it began' log line"
  timeout 8 bash -c 'exec 3<>/dev/tcp/1.1.1.1/443' 2>/dev/null && pass "internet back" || fail "no internet after the restart"
  msg "The restart ended the isolation. Network is back."
  set_phase no-restart
fi

if [ "$(phase)" = no-restart ]; then
  # ----- 5: a new root account
  if step "5 of 5" "New root account" "Adds account pahroot2 (uid 0, no login), waits for the
break-in alert, removes it. pahara is back in email-only mode.

Stops: nothing."; then
    busy "Adding pahroot2, waiting for the alert (up to 90 s)"
    cfg email "" "$(allow)"
    useradd -o -u 0 -g 0 -M -N -s /usr/sbin/nologin pahroot2
    # /etc/passwd is compared once a minute: wait past one round before taking the account away again
    waitfor 90 alerts_has "BREAK-IN SIGN: new root account" && pass "new uid-0 account: break-in sign" || fail "new uid-0 account not reported as a break-in sign"
    drop_accounts pahroot2
  else skip "new root account"; fi

  busy "Removing the test accounts"
  cfg email "" "$(allow)"
  drop_accounts pahbeta pahtoor && pass "test accounts removed (pahtoor, pahbeta, pahroot2)"
  set_phase done
  show_results
  if yesno "Keep pahara installed (email-only mode)?

Remove = pahara purge (asks for the emailed code).
Records and test results are kept in /root either way." "Keep" "Remove"; then
    msg "pahara stays in email-only mode. Remove later: sudo pahara purge"
  else
    cleanup; clear; echo "pahara removed. Records and results are in /root."; exit 0
  fi
fi

[ "$(phase)" = done ] && show_results
stop_busy; clear
echo "Results: $RES   ($(grep -c '^PASS' "$RES") passed, $(grep -c '^FAIL' "$RES") failed, $(grep -c '^SKIP' "$RES") skipped)"
echo "Remove pahara and the test accounts: sudo bash $0 --cleanup"
