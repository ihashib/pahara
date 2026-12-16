#!/usr/bin/env bash
# Run the analyzer's sandbox self-test under the real systemd restrictions of pahara-analyzer.service, as a
# transient unit of the calling user's systemd (no root needed). Containers can't test this: they have no systemd.
#   tests/systemd/analyzer-sandbox.sh [path/to/pahara]
set -euo pipefail
B=${1:-$(dirname "$0")/../../target/debug/pahara}; B=$(realpath "$B")
export XDG_RUNTIME_DIR=${XDG_RUNTIME_DIR:-/run/user/$(id -u)}
export DBUS_SESSION_BUS_ADDRESS=${DBUS_SESSION_BUS_ADDRESS:-unix:path=$XDG_RUNTIME_DIR/bus}
U=$(dirname "$0")/../../packaging/systemd/pahara-analyzer.service
props=()
while IFS= read -r l; do props+=(-p "$l"); done < <(grep -E '^(NoNewPrivileges|SystemCallArchitectures|SystemCallFilter|MemoryDenyWriteExecute|LockPersonality|RestrictRealtime|RestrictSUIDSGID|RestrictAddressFamilies)=' "$U")
S=$(mktemp -d)
trap 'rm -rf "$S"' EXIT
systemd-run --user --wait --pipe --quiet "${props[@]}" "$B" sandbox-selftest "$S/state"
