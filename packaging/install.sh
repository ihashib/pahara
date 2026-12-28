#!/usr/bin/env bash
# Install pahara from a GitHub release, checking the maintainers' signature before anything runs as root.
# First check this script itself (the key's fingerprint is published in README.md, SECURITY.md and https://ihashib.github.io/pahara):
#   curl -fsSLO https://github.com/ihashib/pahara/releases/download/vX.Y.Z/install.sh
#   curl -fsSLO https://github.com/ihashib/pahara/releases/download/vX.Y.Z/install.sh.sig
#   ssh-keygen -Y verify -f allowed_signers -I release@pahara -n pahara-release -s install.sh.sig < install.sh
#   sudo bash install.sh X.Y.Z
# The public key is written right here, so a tampered download can't bring its own key. The signed SHA256SUMS names
# the version, so an older release can't be passed off as a newer one; installing an older version than the one
# installed is refused unless ALLOW_DOWNGRADE=1.
set -euo pipefail
REPO=ihashib/pahara
ALLOWED_SIGNERS='release@pahara namespaces="pahara-release" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINxmo9W6pGhdS0y+aVfz3U28oxkrusJ1BVByJO1JEXO6'
[ "$(id -u)" = 0 ] || { echo "run with sudo"; exit 1; }
for t in ssh-keygen sha256sum curl tar; do command -v $t >/dev/null || { echo "needs $t"; exit 1; }; done
case $(uname -m) in x86_64) arch=x86_64 ;; *) echo "no build for $(uname -m)"; exit 1 ;; esac
ver=${1:?usage: sudo bash install.sh X.Y.Z (the version whose install.sh you checked)}
echo "$ver" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$' || { echo "not a version: $ver"; exit 1; }
if command -v pahara >/dev/null && [ "${ALLOW_DOWNGRADE:-0}" != 1 ]; then
  have=$(pahara --version 2>/dev/null | awk '{print $2}')
  # with "~" for "-", sort -V puts 0.1.0-beta.1 before 0.1.0
  older=$(printf '%s\n%s\n' "$have" "$ver" | tr - '~' | sort -V | head -1 | tr '~' -)
  if [ -n "$have" ] && [ "$older" = "$ver" ] && [ "$have" != "$ver" ]; then
    echo "!! $ver is older than the installed $have: refusing (ALLOW_DOWNGRADE=1 to do it anyway)"; exit 1
  fi
fi
name=pahara-$ver-$arch.tar.gz
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
base=https://github.com/$REPO/releases/download/v$ver
for f in SHA256SUMS SHA256SUMS.sig "$name"; do curl -fsSL --proto '=https' -o "$tmp/$f" "$base/$f"; done
printf '%s\n' "$ALLOWED_SIGNERS" > "$tmp/allowed_signers"
ssh-keygen -Y verify -f "$tmp/allowed_signers" -I release@pahara -n pahara-release -s "$tmp/SHA256SUMS.sig" < "$tmp/SHA256SUMS" \
  || { echo "!! signature check FAILED: not installing"; exit 1; }
[ "$(sed -n 's/^# pahara \(.*\)$/\1/p' "$tmp/SHA256SUMS" | head -1)" = "$ver" ] \
  || { echo "!! the signed list is for another version: not installing"; exit 1; }
(cd "$tmp" && awk -v n="$name" '$2 == n' SHA256SUMS | sha256sum --quiet -c -) \
  || { echo "!! $name does not match the signed list: not installing"; exit 1; }
tar -xzf "$tmp/$name" -C "$tmp" --no-same-owner
"$tmp/pahara-$ver-$arch/install-files.sh"
echo "Next: sudo pahara setup"
