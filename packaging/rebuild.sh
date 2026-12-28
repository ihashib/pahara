#!/usr/bin/env bash
# Build the release files in a fixed environment, so anyone can rebuild a release and compare it byte for byte:
#   packaging/rebuild.sh X.Y.Z [target]      (from a checkout of the tag vX.Y.Z; output in ../rebuild)
# The same script builds the release in CI. Fixed: the container (Ubuntu 24.04 pinned by digest), the system
# packages (Ubuntu's snapshot service at SNAPSHOT), the Rust toolchain (rust-toolchain.toml, via a rustup-init whose
# checksum is written here), the crates (Cargo.lock), the time (the tag's commit) and the paths in the binary.
set -euo pipefail
cd "$(dirname "$0")/.."
ver=${1:?version}; target=${2:-$(uname -m)-unknown-linux-musl}
echo "$ver" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$' || { echo "bad version"; exit 1; }
[ "$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)" = "$ver" ] || { echo "Cargo.toml is not $ver: check out the tag"; exit 1; }
IMAGE=ubuntu@sha256:fe81560990fae86dc4743202b2cb4d3df98d0bcf949173cecef15ce1127ef852   # noble-20261024.1
SNAPSHOT=20261101T000000Z
RUSTUP=1.28.2   # checksums below as published at static.rust-lang.org/rustup/archive/1.28.2/ (checked 2026-12-15)
case $(uname -m) in
  x86_64) RUSTUP_SHA=20a06e644b0d9bd2fbdbfd52d42540bdde820ea7df86e92e533c073da0cdd43c ;;
  aarch64) RUSTUP_SHA=e3853c5a252fca15252d07cb23a1bdd9377a8c6f3efa01531109281ae47f841c ;;
  *) echo "no build for $(uname -m)"; exit 1 ;;
esac
epoch=$(git log -1 --format=%ct)
out=${REBUILD_DIR:-../rebuild}; mkdir -p "$out"
docker run --rm -v "$PWD:/src:ro" -v "$(realpath "$out"):/out" -e SOURCE_DATE_EPOCH="$epoch" "$IMAGE" bash -euo pipefail -c "
  # the image has no certificates and the snapshot service needs https; everything after them is from the snapshot
  apt-get update -qq -o APT::Update::Error-Mode=any
  apt-get install -y -qq --no-install-recommends ca-certificates >/dev/null
  sed -i -E 's#^URIs: .*#URIs: https://snapshot.ubuntu.com/ubuntu/$SNAPSHOT/#' /etc/apt/sources.list.d/ubuntu.sources
  apt-get update -qq -o APT::Update::Error-Mode=any
  apt-get install -y -qq --no-install-recommends gcc libc6-dev musl-tools curl git >/dev/null
  curl -fsSL --proto '=https' -o /tmp/rustup-init https://static.rust-lang.org/rustup/archive/$RUSTUP/\$(uname -m)-unknown-linux-gnu/rustup-init
  echo '$RUSTUP_SHA  /tmp/rustup-init' | sha256sum -c --quiet -
  chmod +x /tmp/rustup-init && /tmp/rustup-init -y -q --profile minimal --default-toolchain none >/dev/null
  . \$HOME/.cargo/env
  cp -r /src /build && cd /build && rm -rf target dist
  rustup show active-toolchain >/dev/null && rustup target add $target >/dev/null
  arch=$target; arch=\${arch%%-*}
  export CC_\${arch}_unknown_linux_musl=musl-gcc   # AWS-LC is C: it must see musl's headers, not glibc's
  export RUSTFLAGS='--remap-path-prefix=/build=/build --remap-path-prefix=/root/.cargo=/cargo --remap-path-prefix=/root/.rustup=/rustup -C target-feature=+crt-static'
  cargo build --locked --release --target $target
  packaging/build-tarball.sh $target >/dev/null
  packaging/deb/build-deb.sh $target >/dev/null
  cp dist/*.tar.gz dist/*.deb /out/
"
(cd "$out" && sha256sum ./*.tar.gz ./*.deb)
