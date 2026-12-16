#!/usr/bin/env bash
# Build the release tarball for one target from an already built binary.
#   packaging/build-tarball.sh x86_64-unknown-linux-musl
# Output: dist/pahara-<version>-<arch>.tar.gz and .sha256
set -euo pipefail
cd "$(dirname "$0")/.."
target=${1:?target triple}
arch=${target%%-*}
version=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)
bin=target/$target/release/pahara
[ -x "$bin" ] || { echo "build first: cargo build --release --locked --target $target"; exit 1; }
name=pahara-$version-$arch
root=dist/$name
rm -rf "$root"; mkdir -p "$root"/{bin,systemd,sysusers.d,tmpfiles.d,audit,doc}
install -m 755 "$bin" "$root/bin/pahara"
install -m 644 packaging/systemd/* "$root/systemd/"
install -m 644 packaging/sysusers.d/pahara.conf "$root/sysusers.d/"
install -m 644 packaging/tmpfiles.d/pahara.conf "$root/tmpfiles.d/"
install -m 644 packaging/audit/pahara.rules "$root/audit/"
install -m 644 README.md LICENSE SECURITY.md THREAT_MODEL.md docs/*.md "$root/doc/" 2>/dev/null || install -m 644 README.md LICENSE SECURITY.md "$root/doc/"
install -m 755 packaging/install-files.sh "$root/install-files.sh"
# Reproducible: fixed order, owner, modes and time; gzip without a name or time in its header.
tar --sort=name --owner=0 --group=0 --numeric-owner --mode='u+rwX,go+rX,go-w' --format=gnu \
  --mtime="@${SOURCE_DATE_EPOCH:-0}" -C dist -cf - "$name" | gzip -9 -n > "dist/$name.tar.gz"
(cd dist && sha256sum "$name.tar.gz" > "$name.tar.gz.sha256")
echo "dist/$name.tar.gz"
