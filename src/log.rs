use std::ops::Range;

use crate::MAX_ENTRY_SIZE;
use crate::checkpoint::Checkpoint;
use crate::error::{Error, Result};
use crate::hash::{Hash, leaf_hash, node_hash};
use crate::proof::{ConsistencyProof, InclusionProof};
use crate::storage::Storage;
use crate::tree::{self, HashReader, new_stored_hashes, stored_hash_count, stored_hash_index};

/// An append-only Merkle tree log on top of a [`Storage`] backend.
///
/// `Log` is not internally synchronised; wrap it in a mutex to share it.
#[derive(Debug)]
pub struct Log<S> {
    storage: S,
}

/// Stored hashes of the backend plus hashes computed for a pending batch.
struct Overlay<'a, S> {
    base: &'a S,
    base_count: u64,
    pending: &'a [Hash],
}

impl<S: HashReader> HashReader for Overlay<'_, S> {
    fn stored_hash(&self, index: u64) -> Result<Hash> {
        if index < self.base_count {
            self.base.stored_hash(index)
        } else {
            usize::try_from(index - self.base_count)
                .ok()
                .and_then(|i| self.pending.get(i))
                .copied()
                .ok_or_else(|| Error::OutOfRange(format!("stored hash {index}")))
        }
    }
}

impl<S: Storage> Log<S> {
    /// Wraps a storage backend.
    pub fn new(storage: S) -> Self {
        Log { storage }
    }

    /// The underlying storage.
    pub fn storage(&self) -> &S {
        &self.storage
    }

    /// Unwraps the underlying storage.
    pub fn into_storage(self) -> S {
        self.storage
    }

    /// Number of entries in the log.
    pub fn size(&self) -> u64 {
        self.storage.len()
    }

    /// Root hash of the current tree.
    pub fn root(&self) -> Result<Hash> {
        tree::root_hash(&self.storage, self.size())
    }

    /// Root hash of the tree formed by the first `size` entries.
    pub fn root_at(&self, size: u64) -> Result<Hash> {
        self.check_size(size)?;
        tree::root_hash(&self.storage, size)
    }

    /// Appends one entry and returns its index.
    pub fn append(&mut self, entry: &[u8]) -> Result<u64> {
        Ok(self.append_batch(&[entry])?.start)
    }

    /// Appends several entries as a single durable commit and returns the
    /// range of indexes they were assigned.
    pub fn append_batch<E: AsRef<[u8]>>(&mut self, entries: &[E]) -> Result<Range<u64>> {
        let start = self.size();
        for e in entries {
            let len = e.as_ref().len();
            if len > MAX_ENTRY_SIZE {
                return Err(Error::EntryTooLarge {
                    size: len,
                    limit: MAX_ENTRY_SIZE,
                });
            }
        }
        if entries.is_empty() {
            return Ok(start..start);
        }
        let base_count = stored_hash_count(start);
        let mut pending: Vec<Hash> = Vec::with_capacity(entries.len() * 2);
        for (i, e) in entries.iter().enumerate() {
            let n = start + i as u64;
            let new = {
                let view = Overlay {
                    base: &self.storage,
                    base_count,
                    pending: &pending,
                };
                new_stored_hashes(n, leaf_hash(e.as_ref()), |idx| view.stored_hash(idx))?
            };
            pending.extend(new);
        }
        let end = start + entries.len() as u64;
        let root = tree::root_hash(
            &Overlay {
                base: &self.storage,
                base_count,
                pending: &pending,
            },
            end,
        )?;
        let refs: Vec<&[u8]> = entries.iter().map(AsRef::as_ref).collect();
        self.storage.append(&refs, &pending, root)?;
        Ok(start..end)
    }

    /// Returns entry `index`.
    pub fn entry(&self, index: u64) -> Result<Vec<u8>> {
        self.storage.entry(index)
    }

    /// Returns the stored leaf hash of entry `index`.
    pub fn leaf_hash(&self, index: u64) -> Result<Hash> {
        if index >= self.size() {
            return Err(Error::OutOfRange(format!("entry {index}")));
        }
        self.storage.stored_hash(stored_hash_index(0, index))
    }

    /// Inclusion proof for entry `index` in the tree of the first `size`
    /// entries.
    pub fn inclusion_proof(&self, index: u64, size: u64) -> Result<InclusionProof> {
        self.check_size(size)?;
        Ok(InclusionProof {
            index,
            size,
            hashes: tree::inclusion_path(&self.storage, index, size)?,
        })
    }

    /// Consistency proof between the trees of the first `old` and `new`
    /// entries.
    pub fn consistency_proof(&self, old: u64, new: u64) -> Result<ConsistencyProof> {
        self.check_size(new)?;
        Ok(ConsistencyProof {
            old,
            new,
            hashes: tree::consistency_path(&self.storage, old, new)?,
        })
    }

    /// The current tree head as an unsigned checkpoint.
    pub fn checkpoint(&self, origin: &str) -> Result<Checkpoint> {
        Ok(Checkpoint {
            origin: origin.to_owned(),
            size: self.size(),
            root: self.root()?,
            extensions: Vec::new(),
        })
    }

    /// Full integrity check: re-reads every entry, recomputes every stored
    /// hash from scratch and compares it with what the backend holds.
    /// Runs in O(n) time and O(log n) memory.
    pub fn verify_storage(&self) -> Result<()> {
        let size = self.size();
        // Right frontier of complete subtrees, as (level, hash).
        let mut stack: Vec<(u32, Hash)> = Vec::new();
        let mut idx = 0u64;
        for n in 0..size {
            let leaf = leaf_hash(&self.storage.entry(n)?);
            // Recompute this append's stored hashes from the frontier,
            // without trusting any stored sibling.
            let mut h = leaf;
            let mut recomputed = vec![h];
            let mut level = 0u32;
            while let Some(&(l, left)) = stack.last() {
                if l != level {
                    break;
                }
                stack.pop();
                h = node_hash(&left, &h);
                recomputed.push(h);
                level += 1;
            }
            stack.push((level, h));
            for (k, want) in recomputed.iter().enumerate() {
                let got = self.storage.stored_hash(idx + k as u64)?;
                if &got != want {
                    return Err(Error::Corrupt(format!(
                        "stored hash {} (entry {n}) is wrong",
                        idx + k as u64
                    )));
                }
            }
            idx += recomputed.len() as u64;
        }
        debug_assert_eq!(idx, stored_hash_count(size));
        Ok(())
    }

    fn check_size(&self, size: u64) -> Result<()> {
        if size > self.size() {
            return Err(Error::OutOfRange(format!(
                "tree size {size} exceeds log size {}",
                self.size()
            )));
        }
        Ok(())
    }
}
