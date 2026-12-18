# Releasing

The release key is an SSH key on a hardware token (`ssh-keygen -t ed25519-sk`) and never touches
CI. Its public half is in `packaging/install.sh` and `packaging/allowed_signers`; the fingerprint is
published in README.md, SECURITY.md and on the project page (https://ihashib.github.io/pahara).
Key changes are announced in all three and signed with the old key.

## Steps

1. Bump `version` in `Cargo.toml`, update `CHANGELOG.md`. Check `scripts/crate-age`,
   `cargo deny check` and `cargo audit`.
2. Push a signed tag on `main`: `git tag -s vX.Y.Z && git push origin vX.Y.Z`. The release workflow:
   - **gate**: tag matches `Cargo.toml`, is signed, is on `main`; dependency checks run before
     anything compiles
   - **ci**: full test suite on the same commit
   - **build**: `packaging/rebuild.sh` builds the tarballs and `.deb`; the `.rpm` is built in a
     pinned Fedora 43 image. Read-only, no tokens
   - **attest**: `SHA256SUMS` (first line is the version) and build-provenance attestations
   - **draft**: after approval of the `release` environment, a draft release. Files are never
     replaced, and `install.sh` is never uploaded here
3. On a trusted machine, from the tag:
   - `packaging/rebuild.sh X.Y.Z` (rebuilds into `../rebuild`)
   - `gh release download vX.Y.Z -D release`
   - `packaging/sign.sh <key> release`: checks attestations and `SHA256SUMS`, checks the rebuild
     is byte-identical (tarballs and `.deb`), then signs `SHA256SUMS` and `install.sh`.
     Repeat on x86_64 and aarch64.
4. Upload `SHA256SUMS.sig`, `install.sh` and `install.sh.sig` to the draft and publish.
5. Update the AUR `PKGBUILD` from `SHA256SUMS`.

`install.sh` verifies `SHA256SUMS.sig`, checks the signed list names the requested version, checks
the tarball, and refuses downgrades unless `ALLOW_DOWNGRADE=1`.

## Lost or exposed key

Add it with `@revoked` to `packaging/allowed_signers`, create a new key, publish the new fingerprint
in all three places, and release a version signed with the new key with a notice in `CHANGELOG.md`
and `SECURITY.md`.
