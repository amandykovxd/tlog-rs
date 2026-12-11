//! Storage backends.
//!
//! A backend stores two append-only sequences: the raw entries and the
//! stored hashes (see [`crate::tree`] for their layout). It knows nothing
//! about Merkle trees beyond that; [`crate::Log`] computes every hash.

mod file;
mod memory;

pub use file::{FileStorage, Recovery};
pub use memory::MemoryStorage;

use crate::error::Result;
use crate::hash::Hash;
use crate::tree::HashReader;

/// An append-only store of entries and stored hashes.
pub trait Storage: HashReader {
    /// Number of committed entries.
    fn len(&self) -> u64;

    /// Whether the store holds no entries.
    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns entry `index` (which must be below [`Storage::len`]).
    fn entry(&self, index: u64) -> Result<Vec<u8>>;

    /// Appends `entries` together with the stored hashes they produce and
    /// the resulting root hash.
    ///
    /// `hashes` holds exactly the stored hashes for positions
    /// `stored_hash_count(len)..stored_hash_count(len + entries.len())`.
    /// Durable backends must not report success until the append (and the
    /// new size) would survive a crash, and must not expose a partially
    /// applied append after one.
    fn append(&mut self, entries: &[&[u8]], hashes: &[Hash], root: Hash) -> Result<()>;
}
