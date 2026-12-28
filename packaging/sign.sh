#!/usr/bin/env bash
# Sign a release on a trusted machine with the maintainers' SSH signing key (the private key, or its .pub
# file if an SSH agent holds the key). Never run on a server or in CI.
#   packaging/sign.sh id_pahara_release.pub DIR
# DIR holds the draft release's files (gh release download vX.Y.Z -D DIR). Before signing, this checks:
#   1. the build-provenance attestation of every file (it came from this repository's release workflow);
#   2. that SHA256SUMS lists exactly those files with the right hashes and names the version;
#   3. that your own reproducible rebuild (packaging/rebuild.sh, run first, on each machine type) gives the same
#      tarballs and .deb files (the .rpm rests on its attestation).
# Then it signs SHA256SUMS (which binds every file to the version) and install.sh, and checks both signatures.
set -euo pipefail
key=${1:?signing key}; dir=${2:?folder with the release files}
here=$(cd "$(dirname "$0")" && pwd)
cd "$dir"
repo=${PAHARA_REPO:-ihashib/pahara}
ver=$(sed -n 's/^# pahara \(.*\)$/\1/p' SHA256SUMS | head -1)
echo "$ver" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$' || { echo "SHA256SUMS names no valid version"; exit 1; }
sha256sum --quiet -c SHA256SUMS
for f in $(awk '!/^#/ {print $2}' SHA256SUMS) SHA256SUMS; do
  gh attestation verify "$f" --repo "$repo" >/dev/null || { echo "!! no valid attestation for $f"; exit 1; }
done
# every tarball and .deb must match your own rebuild byte for byte (the .rpm is checked by its attestation only)
for t in pahara-"$ver"-*.tar.gz pahara_*.deb; do
  [ -e "$t" ] || continue
  mine=${REBUILD_DIR:-../rebuild}/$t
  [ -f "$mine" ] || { echo "!! rebuild $t first (packaging/rebuild.sh $ver on that machine type) and keep it in ${REBUILD_DIR:-../rebuild}"; exit 1; }
  [ "$(sha256sum < "$t")" = "$(sha256sum < "$mine")" ] || { echo "!! $t differs from your own rebuild: do not sign"; exit 1; }
done
[ -f install.sh ] || cp "$here/install.sh" install.sh 2>/dev/null || { echo "put install.sh (from the tagged source) here"; exit 1; }
for f in SHA256SUMS install.sh; do
  ssh-keygen -Y sign -f "$key" -n pahara-release "$f" >/dev/null
  ssh-keygen -Y verify -f "$here/allowed_signers" -I release@pahara -n pahara-release -s "$f.sig" < "$f" >/dev/null
  echo "signed $f"
done
echo "Upload SHA256SUMS.sig, install.sh and install.sh.sig to the draft release, then publish it."
