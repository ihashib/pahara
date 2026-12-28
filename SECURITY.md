# Security policy

## Reporting

Don't open a public issue. Use GitHub's private vulnerability reporting (Security tab → "Report a
vulnerability") and include:

- what an attacker can do and what access they need first
- steps to reproduce or a proof of concept
- pahara version, distro, kernel

Expect a reply within 3 days, and a fix plus advisory within 30 days before details are public.
Reporters are credited unless they prefer not to be.

## Scope

In scope:

- code execution, privilege escalation, reading pahara's secrets, abusing the responder
- bypassing detection or response that the threat model says it covers
- denial of service against the agent from an unprivileged user
- weaknesses in the build or release process

Out of scope:

- attackers who already have root or kernel code execution (see [THREAT_MODEL.md](THREAT_MODEL.md))
- issues that need settings the docs warn against

## Verifying a release

Releases are signed with an SSH key that is used only for this and never touches CI.

Fingerprint: `SHA256:hnGYY3gq5xBwpqigH2TO5GWpxxnqKRz3Gr9ekjZ4ajA` (also on https://ihashib.github.io/pahara)

```
ssh-keygen -Y verify -f allowed_signers -I release@pahara -n pahara-release -s SHA256SUMS.sig < SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS
gh attestation verify <file> --repo ihashib/pahara
```
