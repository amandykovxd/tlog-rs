//! An append-only Merkle tree transparency log.
//!
//! * Hashing follows RFC 6962 section 2.1 (unchanged in RFC 9162):
//!   `leaf = SHA-256(0x00 || entry)`, `node = SHA-256(0x01 || left || right)`.
//! * Inclusion and consistency proofs are generated with the RFC 6962
//!   recursive definitions and verified with the RFC 9162 algorithms.
//! * Tree heads are emitted as C2SP `tlog-checkpoint` bodies signed as
//!   C2SP `signed-note`s with Ed25519.
//! * Witness cosignatures (C2SP `tlog-cosignature`) can be made and
//!   verified, and required with a C2SP `tlog-policy` quorum
//!   ([`policy::Policy`]).
//! * A log can be exported as static files in the C2SP `tlog-tiles` layout,
//!   and such a directory can be verified against a checkpoint ([`tiles`]).
//! * Storage is pluggable: [`storage::MemoryStorage`] or the crash-safe
//!   [`storage::FileStorage`].
//!
//! ```
//! use tlog_rs::{Log, hash::leaf_hash, note::Signer, storage::MemoryStorage};
//!
//! let mut log = Log::new(MemoryStorage::new());
//! for e in ["a", "b", "c"] {
//!     log.append(e.as_bytes())?;
//! }
//! let root = log.root()?;
//!
//! // Prove that "b" (index 1) is in the tree of size 3.
//! let proof = log.inclusion_proof(1, 3)?;
//! proof.verify(&leaf_hash(b"b"), &root)?;
//!
//! // Sign the tree head.
//! let signer = Signer::from_seed("example.com/log", &[0u8; 32])?;
//! let note = log.checkpoint("example.com/log")?.sign(&[&signer])?;
//! assert!(note.starts_with("example.com/log\n3\n"));
//! # Ok::<(), tlog_rs::Error>(())
//! ```

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod checkpoint;
mod error;
mod fs_util;
pub mod hash;
mod log;
pub mod note;
pub mod policy;
pub mod proof;
pub mod storage;
pub mod tiles;
pub mod tree;

pub use crate::error::{Error, Result};
pub use crate::log::Log;

/// Largest accepted entry, in bytes (16 MiB).
pub const MAX_ENTRY_SIZE: usize = 16 << 20;
