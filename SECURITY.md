# Security policy

## Status

`tlog-rs` is a learning-scale, single-node project. It has not been
audited, and it is not used in production anywhere that the author knows
of. Please read the threat model and limitations in the README before
relying on it.

## Reporting a vulnerability

Please report suspected vulnerabilities privately through GitHub's
[private vulnerability reporting](https://github.com/qoima-wallet/tlog-rs/security/advisories/new)
rather than in a public issue.

Useful reports include: proofs or signed notes that verify when they
should not (or vice versa), inputs that make a parser or verifier panic or
consume unbounded resources, and crash/recovery sequences that lose a
committed entry or expose a partial append.

There is no bug bounty. I will acknowledge reports as soon as I can and
credit reporters in the changelog unless they prefer otherwise.

## Supported versions

Only the latest commit on `main` receives fixes.
