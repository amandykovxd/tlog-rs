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
- `index.dat`: a persisted entry offset index, so `FileStorage::open`
  checks only the last committed record instead of reading all of
  `entries.dat`, and no longer keeps the offsets in memory. Logs without
  the file are upgraded on their first open. `Recovery` gained
  `discarded_index_bytes` and `rebuilt_index_slots`.
- Witness cosignatures (C2SP `tlog-cosignature`, Ed25519, signature type
  `0x04`): `note::open` and `checkpoint::open_checkpoint` verify them for
  cosignature verifier keys (`Verifier::new_cosignature`, or a type
  `0x04` vkey), and `NoteSignature::timestamp` reports when each was
  made. `note::Cosigner` and `Checkpoint::cosign` make them.
- `policy::Policy` and `policy::Quorum`: trusted logs plus a quorum of
  witnesses (single witnesses and k-of-n groups, nested), parsed from
  C2SP `tlog-policy` files or built in code. `Policy::open_checkpoint`
  accepts a checkpoint only if one of the logs signed it and the verified
  cosignatures satisfy the quorum.
- `tlog verify` (checkpoint, inclusion, consistency): `--witness-key`
  and `--witness-threshold`, or `--policy FILE`, to require witness
  cosignatures. `verify checkpoint` prints who cosigned and when.
- Interoperability tests with real witness-cosigned checkpoints (the age
  keyserver's log and its published policy, and an Armored Witness
  firmware log) and known-answer cosignature vectors computed with
  Python's `cryptography` package.
- Static tiles (C2SP `tlog-tiles`): `tiles::export` and `tlog export`
  write a log to a directory that any web server can host. Repeated
  exports add the new tiles only, and the checkpoint is replaced after
  all of its tiles are on disk. Entries over 65,535 bytes do not fit in
  the format: the export stops with `Error::EntryTooLargeForBundle`, and
  `tlog append` prints a note about them.
- `tiles::TileReader` and `tlog verify tiles` check such a directory
  against a checkpoint, without trusting it, and build inclusion proofs
  from the tiles.
- Conformance tests in CI: Tessera's client and integrity checker read
  exported logs of 12 sizes, up to 256,257 entries.

### Changed

- `Verifier::from_vkey` also accepts cosignature keys (type `0x04`); use
  `Verifier::signature_type` to tell them apart. `NoteSignature` has a
  new `timestamp` field.
- `tlog verify`: `--vkey-file` is optional when `--policy` is given, and
  errors about a checkpoint name its file.
