use crate::error::{Error, Result};
use crate::hash::Hash;
use crate::storage::Storage;
use crate::tree::HashReader;

/// Volatile in-memory storage. Useful for tests, benchmarks and as a
/// reference for the file backend.
#[derive(Clone, Debug, Default)]
pub struct MemoryStorage {
    entries: Vec<Vec<u8>>,
    hashes: Vec<Hash>,
}

impl MemoryStorage {
    /// Creates an empty store.
    pub fn new() -> Self {
        Self::default()
    }
}

impl HashReader for MemoryStorage {
    fn stored_hash(&self, index: u64) -> Result<Hash> {
        usize::try_from(index)
            .ok()
            .and_then(|i| self.hashes.get(i))
            .copied()
            .ok_or_else(|| Error::OutOfRange(format!("stored hash {index}")))
    }
}

impl Storage for MemoryStorage {
    fn len(&self) -> u64 {
        self.entries.len() as u64
    }

    fn entry(&self, index: u64) -> Result<Vec<u8>> {
        usize::try_from(index)
            .ok()
            .and_then(|i| self.entries.get(i))
            .cloned()
            .ok_or_else(|| Error::OutOfRange(format!("entry {index}")))
    }

    fn append(&mut self, entries: &[&[u8]], hashes: &[Hash], _root: Hash) -> Result<()> {
        self.entries.extend(entries.iter().map(|e| e.to_vec()));
        self.hashes.extend_from_slice(hashes);
        Ok(())
    }
}
