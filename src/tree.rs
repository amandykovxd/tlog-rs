//! Tree arithmetic and proof generation.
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
//!
//! # Proofs
//!
//! Proofs are generated with the recursive definitions from RFC 6962
//! section 2.1.1 (`PATH`) and 2.1.2 (`PROOF` / `SUBPROOF`), which RFC 9162
//! section 2.1.3/2.1.4 keeps unchanged. Every subtree hash the recursion
//! needs is assembled from at most `log2(n)` stored hashes.

use crate::error::{Error, Result};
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

/// The inverse of [`stored_hash_index`]: the `(level, n)` whose hash is at
/// position `index`.
pub fn split_stored_hash_index(index: u64) -> (u32, u64) {
    // Appending leaf n writes the positions from stored_hash_count(n) on:
    // its own hash, then one per level for the subtrees it completes. Find
    // the leaf that wrote `index`. As stored_hash_count(n) is just below
    // 2n, it is at or a little after leaf index / 2.
    let mut n = index / 2;
    let mut first = stored_hash_count(n);
    while let Some(next) = first.checked_add(1 + u64::from(n.trailing_ones()))
        && next <= index
    {
        n += 1;
        first = next;
    }
    let level = (index - first) as u32;
    (level, n >> level)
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

/// Largest power of two strictly less than `n` (`n >= 2`).
fn split_point(n: u64) -> u64 {
    debug_assert!(n >= 2);
    1 << (63 - (n - 1).leading_zeros())
}

/// `MTH(D[lo:hi])`: the RFC 6962 hash of the leaves in `[lo, hi)`.
///
/// The caller must ensure `hi` does not exceed the number of leaves whose
/// hashes are present in `r`.
pub fn subtree_hash<R: HashReader + ?Sized>(r: &R, lo: u64, hi: u64) -> Result<Hash> {
    if lo >= hi {
        return if lo == hi {
            Ok(Hash::EMPTY)
        } else {
            Err(Error::OutOfRange(format!("subtree [{lo}, {hi})")))
        };
    }
    let width = hi - lo;
    if width.is_power_of_two() && lo.is_multiple_of(width) {
        // A complete, aligned subtree is stored directly.
        let level = width.trailing_zeros();
        return r.stored_hash(stored_hash_index(level, lo >> level));
    }
    // Otherwise split exactly as MTH does: the left part is the largest
    // power of two smaller than the width.
    let k = split_point(width);
    let left = subtree_hash(r, lo, lo + k)?;
    let right = subtree_hash(r, lo + k, hi)?;
    Ok(node_hash(&left, &right))
}

/// Root hash of the first `size` leaves.
pub fn root_hash<R: HashReader + ?Sized>(r: &R, size: u64) -> Result<Hash> {
    subtree_hash(r, 0, size)
}

/// RFC 6962 `PATH(index, D[0:size])`: the audit path for leaf `index` in
/// the tree of the first `size` leaves, ordered from the leaf upwards.
pub fn inclusion_path<R: HashReader + ?Sized>(r: &R, index: u64, size: u64) -> Result<Vec<Hash>> {
    if index >= size {
        return Err(Error::OutOfRange(format!(
            "leaf index {index} is not below tree size {size}"
        )));
    }
    // Walk the recursion top-down, collecting siblings, then reverse so the
    // result is leaf-first as in the RFC.
    let mut path = Vec::new();
    let (mut lo, mut hi, mut m) = (0u64, size, index);
    while hi - lo > 1 {
        let k = split_point(hi - lo);
        if m < k {
            path.push(subtree_hash(r, lo + k, hi)?);
            hi = lo + k;
        } else {
            path.push(subtree_hash(r, lo, lo + k)?);
            lo += k;
            m -= k;
        }
    }
    path.reverse();
    Ok(path)
}

/// RFC 6962 `PROOF(old, D[0:new])`: a consistency proof between the tree
/// of the first `old` leaves and the tree of the first `new` leaves.
///
/// `old == new` yields an empty proof. `old == 0` is rejected: every tree is
/// trivially consistent with the empty tree, and RFC 9162 does not define a
/// proof for it.
pub fn consistency_path<R: HashReader + ?Sized>(r: &R, old: u64, new: u64) -> Result<Vec<Hash>> {
    if old == 0 || old > new {
        return Err(Error::OutOfRange(format!(
            "consistency proof requires 0 < old <= new (old={old}, new={new})"
        )));
    }
    let mut proof = Vec::new();
    // SUBPROOF(m, D[lo:hi], b), unrolled.
    let (mut lo, mut hi, mut m, mut b) = (0u64, new, old, true);
    loop {
        let n = hi - lo;
        if m == n {
            if !b {
                proof.push(subtree_hash(r, lo, hi)?);
            }
            break;
        }
        let k = split_point(n);
        if m <= k {
            proof.push(subtree_hash(r, lo + k, hi)?);
            hi = lo + k;
        } else {
            proof.push(subtree_hash(r, lo, lo + k)?);
            lo += k;
            m -= k;
            b = false;
        }
    }
    proof.reverse();
    Ok(proof)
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
                assert_eq!(split_stored_hash_index(next), (level, idx));
                next += 1;
                if idx & 1 == 0 {
                    break;
                }
                idx >>= 1;
                level += 1;
            }
        }
    }

    #[test]
    fn split_stored_hash_index_of_large_trees() {
        for leaves in [1 << 20, (1 << 40) + 12_345, i64::MAX as u64] {
            for level in 0..leaves.ilog2() {
                let last = (leaves >> level) - 1;
                for n in [0, last / 2, last] {
                    let index = stored_hash_index(level, n);
                    assert_eq!(split_stored_hash_index(index), (level, n));
                }
            }
        }
        // The largest position does not overflow either.
        assert_eq!(split_stored_hash_index(u64::MAX), (0, 1 << 63));
    }

    #[test]
    fn split_point_values() {
        assert_eq!(split_point(2), 1);
        assert_eq!(split_point(3), 2);
        assert_eq!(split_point(4), 2);
        assert_eq!(split_point(5), 4);
        assert_eq!(split_point(8), 4);
        assert_eq!(split_point(9), 8);
        assert_eq!(split_point(u64::MAX), 1 << 63);
    }
}
