# tlog-rs

[![CI](https://github.com/amandykovxd/tlog-rs/actions/workflows/ci.yml/badge.svg)](https://github.com/amandykovxd/tlog-rs/actions/workflows/ci.yml)

A small, single-node transparency log in Rust: an append-only Merkle
tree with RFC 6962 hashing and RFC 9162 proof verification.

**Status: work in progress.** Implemented so far: hashing, the
stored-hash layout, inclusion proofs (generation and verification) and an
in-memory backend, tested against the
[transparency-dev/merkle](https://github.com/transparency-dev/merkle)
reference vectors. Consistency proofs, signed checkpoints, durable
storage and a CLI are planned; see the issues.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE)
or [MIT license](LICENSE-MIT) at your option.
