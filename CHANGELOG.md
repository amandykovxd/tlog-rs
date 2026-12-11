# Changelog

All notable changes to this project are documented here. The format is
based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added

- RFC 6962 Merkle tree hashing and a stored-hash layout (from Go's
  `sumdb/tlog`) that keeps the hash file append-only.
- Inclusion proofs: generation (RFC 6962 `PATH`) and verification
  (RFC 9162 section 2.1.3.2), with a line-based text encoding.
- In-memory storage backend and the `Log` type.
- Known-answer tests against the transparency-dev/merkle vectors and
  property tests against a naive RFC 6962 transcription.
- CI: fmt, clippy, tests on Linux and macOS, MSRV (1.89), docs,
  cargo-deny.
- Consistency proofs: generation (RFC 6962 `PROOF`) and verification
  (RFC 9162 section 2.1.4.2), tested against the transparency-dev
  consistency vectors and with property tests (tampering, forked history).
- C2SP signed notes (Ed25519) and `tlog-checkpoint` checkpoints, tested
  against the Go `sumdb/note` vectors and a real `sum.golang.org`
  checkpoint.
- Crash-safe file storage (`FileStorage`) with a `HEAD` commit record,
  recovery from torn tail writes, an exclusive lock, and
  `Log::verify_storage` for full integrity checks.
- `tlog` command-line tool: `init`, `append`, `head`, `get`,
  `prove-inclusion`, `prove-consistency`, `verify`, `check`.
