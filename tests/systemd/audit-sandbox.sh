#!/usr/bin/env bash
# Run a dry-run audit under the system-call, namespace, socket and memory restrictions of pahara-audit.service,
# as a transient unit of the calling user's systemd (no root needed: checks that need root just find less). A call the
# filter forbids would kill the audit (SIGSYS) or make it fail; it must finish and print its report.
#   tests/systemd/audit-sandbox.sh [path/to/pahara]
set -euo pipefail
B=${1:-$(dirname "$0")/../../target/debug/pahara}; B=$(realpath "$B")
export XDG_RUNTIME_DIR=${XDG_RUNTIME_DIR:-/run/user/$(id -u)}
export DBUS_SESSION_BUS_ADDRESS=${DBUS_SESSION_BUS_ADDRESS:-unix:path=$XDG_RUNTIME_DIR/bus}
U=$(dirname "$0")/../../packaging/systemd/pahara-audit.service
props=()
while IFS= read -r l; do props+=(-p "$l"); done < <(grep -E '^(NoNewPrivileges|SystemCallArchitectures|SystemCallFilter|MemoryDenyWriteExecute|LockPersonality|RestrictRealtime|RestrictSUIDSGID|RestrictNamespaces|RestrictAddressFamilies)=' "$U")
S=$(mktemp -d); trap 'rm -rf "$S"' EXIT
printf '[mail]\nusername = "me@example.com"\nto = ["me@example.com"]\n[response]\nisolate_allow_ssh_from = ["203.0.113.5"]\n' > "$S/config.toml"
out=$(systemd-run --user --wait --pipe --quiet -p RuntimeMaxSec=900 "${props[@]}" "$B" --config "$S/config.toml" audit --dry-run --state "$S/state" 2>&1) || { echo "FAIL the audit did not finish under the unit's restrictions"; echo "$out" | tail -15; exit 1; }
echo "$out" | grep -q "^Security audit, " && echo "PASS dry-run audit finished under the audit unit's restrictions ($(echo "$out" | grep -c . ) report lines)" || { echo "FAIL no report"; echo "$out" | tail -15; exit 1; }
