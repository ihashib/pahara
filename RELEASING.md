# Releasing

The release key is an ed25519 SSH key used only for releases. It never goes into CI or onto a
machine that runs services. It can stay in an SSH agent (a password manager's, for example): git and
`packaging/sign.sh` then only need the `.pub` file.

Its public half is in `packaging/install.sh`, `packaging/allowed_signers` and
`packaging/aur/PKGBUILD`. The fingerprint is published in README.md, SECURITY.md and on the project
page (https://ihashib.github.io/pahara). Key changes are announced in all three and signed with the
old key.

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
   - `gh release download vX.Y.Z -D ../release`
   - `packaging/sign.sh <key> ../release`: checks attestations and `SHA256SUMS`, checks the rebuild
     is byte-identical (tarballs and `.deb`), then signs `SHA256SUMS` and `install.sh`.
4. Upload `SHA256SUMS.sig`, `install.sh` and `install.sh.sig` to the draft and publish.
5. Update the AUR `PKGBUILD` from `SHA256SUMS` (not for betas: an Arch version can't hold a `-`).

`install.sh` verifies `SHA256SUMS.sig`, checks the signed list names the requested version, checks
the tarball, and refuses downgrades unless `ALLOW_DOWNGRADE=1`.

## Lost or exposed key

Replace the key if it is lost or may be in someone's hands. Create a new one and put it in place of
the old one in `packaging/install.sh`, `packaging/allowed_signers` and `packaging/aur/PKGBUILD`.
Publish the new fingerprint in all three places, with a notice in `CHANGELOG.md` and `SECURITY.md`
signed with the old key if it still exists, and release a version signed with the new key.
