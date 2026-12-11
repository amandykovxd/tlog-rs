//! Tree arithmetic.
//!
//! # Stored-hash layout
//!
//! Every complete (perfect, power-of-two sized, aligned) subtree hash is
//! stored exactly once, in the order in which it becomes computable while
//! appending leaves. This is the layout used by Go's
//! `golang.org/x/mod/sumdb/tlog` (`StoredHashIndex` / `StoredHashCount`):
//! after appending leaf `n`, the stored sequence gains that leaf's hash,
//! followed by the hash of every subtree that leaf completes. The sequence
//! is therefore itself append-only, which is what lets the file backend use
//! a plain append-only hash file.
//!
//! A tree of `n` leaves has `2n - popcount(n)` stored hashes.

use crate::error::Result;
use crate::hash::{Hash, node_hash};

/// Read access to stored hashes, addressed by [`stored_hash_index`].
pub trait HashReader {
    /// Returns the stored hash at position `index`.
    fn stored_hash(&self, index: u64) -> Result<Hash>;
}

/// Position, in the stored-hash sequence, of the hash of the subtree at
/// `level` (0 = leaves) covering leaves `[n << level, (n + 1) << level)`.
pub fn stored_hash_index(level: u32, n: u64) -> u64 {
    // Level L's n'th hash is written right after level L-1's (2n+1)'th hash,
    // so walk down to the right-most leaf of the subtree...
    let mut n = n;
    for _ in 0..level {
        n = 2 * n + 1;
    }
    // ...whose hash is written after n + n/2 + n/4 + ... earlier hashes.
    let mut i = 0u64;
    while n > 0 {
        i += n;
        n >>= 1;
    }
    i + u64::from(level)
}

/// Number of stored hashes in a tree with `n` leaves (`2n - popcount(n)`).
pub fn stored_hash_count(n: u64) -> u64 {
    2 * n - u64::from(n.count_ones())
}

/// Computes the stored hashes that appending leaf number `n` (zero-based)
/// with hash `leaf` adds to the sequence: the leaf hash itself, then one
/// hash for every subtree the leaf completes.
///
/// `read` must return previously stored hashes (any index below
/// `stored_hash_count(n)`).
pub fn new_stored_hashes<F>(n: u64, leaf: Hash, mut read: F) -> Result<Vec<Hash>>
where
    F: FnMut(u64) -> Result<Hash>,
{
    let mut out = vec![leaf];
    let mut h = leaf;
    let mut level = 0u32;
    while (n >> level) & 1 == 1 {
        // `h` is the right child; its left sibling is the complete subtree
        // at the same level immediately before it.
        let left = read(stored_hash_index(level, (n >> level) - 1))?;
        h = node_hash(&left, &h);
        out.push(h);
        level += 1;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Reference formula from `golang.org/x/mod/sumdb/tlog`: count hashes
    /// by summing what each append adds.
    fn count_by_appending(n: u64) -> u64 {
        (0..n).map(|i| 1 + u64::from(i.trailing_ones())).sum()
    }

    #[test]
    fn stored_hash_count_matches_append_sum() {
        for n in 0..2000 {
            assert_eq!(stored_hash_count(n), count_by_appending(n), "n={n}");
        }
    }

    #[test]
    fn stored_hash_index_is_a_bijection_in_append_order() {
        // Enumerate (level, index) pairs in the order appends produce them
        // and check they are numbered 0, 1, 2, ...
        let mut next = 0u64;
        for leaf in 0..1024u64 {
            let mut level = 0;
            let mut idx = leaf;
            loop {
                assert_eq!(
                    stored_hash_index(level, idx),
                    next,
                    "leaf {leaf} level {level}"
                );
                next += 1;
                if idx & 1 == 0 {
                    break;
                }
                idx >>= 1;
                level += 1;
            }
        }
    }
}
