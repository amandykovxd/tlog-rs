//! An append-only Merkle tree transparency log.
//!
//! * Hashing follows RFC 6962 section 2.1 (unchanged in RFC 9162):
//!   `leaf = SHA-256(0x00 || entry)`, `node = SHA-256(0x01 || left || right)`.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod error;
pub mod hash;
pub mod tree;

pub use crate::error::{Error, Result};
