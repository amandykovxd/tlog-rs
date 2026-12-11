//! Proof verification (RFC 9162 sections 2.1.3.2 and 2.1.4.2) and a small
//! text encoding for proofs.
//!
//! Verification is implemented directly from the RFC 9162 algorithms, plus
//! the explicit pre-checks that the RFC leaves to the caller (index below
//! size, `0 < old <= new`, empty proof when sizes are equal). The behaviour
//! matches the reference vectors from `github.com/transparency-dev/merkle`
//! (see `tests/vectors.rs`).

use crate::error::{Error, Result};
use crate::hash::{Hash, node_hash};

/// Upper bound on the number of hashes in any proof for a tree of at most
/// 2^64 - 1 leaves. Parsers reject longer proofs before doing any hashing.
pub const MAX_PROOF_HASHES: usize = 128;

/// Computes the root implied by an inclusion proof (RFC 9162 2.1.3.2).
///
/// Returns an error if the proof has the wrong shape for `(index, size)`.
pub fn root_from_inclusion_proof(
    index: u64,
    size: u64,
    leaf: &Hash,
    proof: &[Hash],
) -> Result<Hash> {
    if index >= size {
        return Err(Error::Verification(format!(
            "leaf index {index} is not below tree size {size}"
        )));
    }
    let (mut fn_, mut sn) = (index, size - 1);
    let mut r = *leaf;
    for p in proof {
        if sn == 0 {
            return Err(Error::Verification("inclusion proof is too long".into()));
        }
        if fn_ & 1 == 1 || fn_ == sn {
            r = node_hash(p, &r);
            if fn_ & 1 == 0 {
                while fn_ & 1 == 0 && fn_ != 0 {
                    fn_ >>= 1;
                    sn >>= 1;
                }
            }
        } else {
            r = node_hash(&r, p);
        }
        fn_ >>= 1;
        sn >>= 1;
    }
    if sn != 0 {
        return Err(Error::Verification("inclusion proof is too short".into()));
    }
    Ok(r)
}

/// Verifies that `leaf` is the hash of entry `index` in the tree of `size`
/// leaves whose root is `root`.
pub fn verify_inclusion(
    index: u64,
    size: u64,
    leaf: &Hash,
    proof: &[Hash],
    root: &Hash,
) -> Result<()> {
    let calculated = root_from_inclusion_proof(index, size, leaf, proof)?;
    if &calculated != root {
        return Err(Error::Verification(format!(
            "inclusion proof yields root {calculated}, expected {root}"
        )));
    }
    Ok(())
}

/// Verifies that the tree of `old` leaves with root `old_root` is a prefix
/// of the tree of `new` leaves with root `new_root` (RFC 9162 2.1.4.2).
pub fn verify_consistency(
    old: u64,
    new: u64,
    old_root: &Hash,
    new_root: &Hash,
    proof: &[Hash],
) -> Result<()> {
    if old > new {
        return Err(Error::Verification(format!(
            "old size {old} is larger than new size {new}"
        )));
    }
    if old == 0 {
        return Err(Error::Verification(
            "consistency with the empty tree is trivially true and has no proof".into(),
        ));
    }
    if old == new {
        if !proof.is_empty() {
            return Err(Error::Verification(
                "sizes are equal but the proof is not empty".into(),
            ));
        }
        if old_root != new_root {
            return Err(Error::Verification(
                "sizes are equal but the roots differ".into(),
            ));
        }
        return Ok(());
    }
    // Step 1.
    if proof.is_empty() {
        return Err(Error::Verification("empty consistency proof".into()));
    }
    // Step 2: if `old` is a power of two, the old root is itself a node in
    // the new tree and is implicitly the first element of the path.
    let mut path = proof.iter();
    let first = if old.is_power_of_two() {
        *old_root
    } else {
        *path.next().expect("proof is non-empty")
    };
    // Step 3.
    let (mut fn_, mut sn) = (old - 1, new - 1);
    // Step 4.
    while fn_ & 1 == 1 {
        fn_ >>= 1;
        sn >>= 1;
    }
    // Step 5.
    let (mut fr, mut sr) = (first, first);
    // Step 6.
    for c in path {
        if sn == 0 {
            return Err(Error::Verification("consistency proof is too long".into()));
        }
        if fn_ & 1 == 1 || fn_ == sn {
            fr = node_hash(c, &fr);
            sr = node_hash(c, &sr);
            if fn_ & 1 == 0 {
                while fn_ & 1 == 0 && fn_ != 0 {
                    fn_ >>= 1;
                    sn >>= 1;
                }
            }
        } else {
            sr = node_hash(&sr, c);
        }
        fn_ >>= 1;
        sn >>= 1;
    }
    // Step 7.
    if sn != 0 {
        return Err(Error::Verification("consistency proof is too short".into()));
    }
    if &fr != old_root {
        return Err(Error::Verification(format!(
            "consistency proof yields old root {fr}, expected {old_root}"
        )));
    }
    if &sr != new_root {
        return Err(Error::Verification(format!(
            "consistency proof yields new root {sr}, expected {new_root}"
        )));
    }
    Ok(())
}

/// An inclusion proof for one leaf in a tree of a given size.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InclusionProof {
    /// Zero-based index of the leaf.
    pub index: u64,
    /// Size of the tree the proof is relative to.
    pub size: u64,
    /// Audit path, leaf first.
    pub hashes: Vec<Hash>,
}

/// A consistency proof between two tree sizes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConsistencyProof {
    /// Size of the older tree.
    pub old: u64,
    /// Size of the newer tree.
    pub new: u64,
    /// Proof hashes, in RFC order.
    pub hashes: Vec<Hash>,
}

const INCLUSION_HEADER: &str = "tlog-rs inclusion proof v1";
const CONSISTENCY_HEADER: &str = "tlog-rs consistency proof v1";

impl InclusionProof {
    /// Verifies the proof for leaf hash `leaf` against `root`.
    pub fn verify(&self, leaf: &Hash, root: &Hash) -> Result<()> {
        verify_inclusion(self.index, self.size, leaf, &self.hashes, root)
    }

    /// Encodes the proof in this crate's line-oriented text format:
    ///
    /// ```text
    /// tlog-rs inclusion proof v1
    /// index <decimal>
    /// size <decimal>
    /// <base64 hash>      (zero or more lines)
    /// ```
    pub fn to_text(&self) -> String {
        encode(
            INCLUSION_HEADER,
            ("index", self.index),
            ("size", self.size),
            &self.hashes,
        )
    }

    /// Parses the format produced by [`InclusionProof::to_text`].
    pub fn from_text(s: &str) -> Result<Self> {
        let (index, size, hashes) = decode(s, INCLUSION_HEADER, "index", "size")?;
        Ok(InclusionProof {
            index,
            size,
            hashes,
        })
    }
}

impl ConsistencyProof {
    /// Verifies the proof between `old_root` and `new_root`.
    pub fn verify(&self, old_root: &Hash, new_root: &Hash) -> Result<()> {
        verify_consistency(self.old, self.new, old_root, new_root, &self.hashes)
    }

    /// Encodes the proof in this crate's text format (see
    /// [`InclusionProof::to_text`]; the size lines are `old` and `new`).
    pub fn to_text(&self) -> String {
        encode(
            CONSISTENCY_HEADER,
            ("old", self.old),
            ("new", self.new),
            &self.hashes,
        )
    }

    /// Parses the format produced by [`ConsistencyProof::to_text`].
    pub fn from_text(s: &str) -> Result<Self> {
        let (old, new, hashes) = decode(s, CONSISTENCY_HEADER, "old", "new")?;
        Ok(ConsistencyProof { old, new, hashes })
    }
}

fn encode(header: &str, a: (&str, u64), b: (&str, u64), hashes: &[Hash]) -> String {
    let mut s = format!("{header}\n{} {}\n{} {}\n", a.0, a.1, b.0, b.1);
    for h in hashes {
        s.push_str(&h.to_base64());
        s.push('\n');
    }
    s
}

/// Parses a non-negative decimal integer with no sign, no leading zeros
/// and no surrounding whitespace.
pub(crate) fn parse_decimal(s: &str) -> Option<u64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) || (s.len() > 1 && s.starts_with('0'))
    {
        return None;
    }
    s.parse().ok()
}

fn decode(s: &str, header: &str, ka: &str, kb: &str) -> Result<(u64, u64, Vec<Hash>)> {
    let malformed = |what: &str| Error::Malformed(format!("proof: {what}"));
    let body = s
        .strip_suffix('\n')
        .ok_or_else(|| malformed("must end with a newline"))?;
    let mut lines = body.split('\n');
    if lines.next() != Some(header) {
        return Err(malformed("unexpected header line"));
    }
    let mut field = |key: &str| -> Result<u64> {
        let line = lines.next().ok_or_else(|| malformed("truncated"))?;
        let v = line
            .strip_prefix(key)
            .and_then(|r| r.strip_prefix(' '))
            .ok_or_else(|| malformed(&format!("expected `{key} <n>`")))?;
        parse_decimal(v).ok_or_else(|| malformed(&format!("bad {key} value")))
    };
    let a = field(ka)?;
    let b = field(kb)?;
    let mut hashes = Vec::new();
    for line in lines {
        if hashes.len() == MAX_PROOF_HASHES {
            return Err(malformed("too many hashes"));
        }
        hashes.push(Hash::from_base64(line).ok_or_else(|| malformed("bad hash line"))?);
    }
    Ok((a, b, hashes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::leaf_hash;

    #[test]
    fn text_roundtrip() {
        let p = InclusionProof {
            index: 5,
            size: 9,
            hashes: vec![leaf_hash(b"a"), leaf_hash(b"b")],
        };
        assert_eq!(InclusionProof::from_text(&p.to_text()).unwrap(), p);
        let c = ConsistencyProof {
            old: 3,
            new: 7,
            hashes: vec![leaf_hash(b"c")],
        };
        assert_eq!(ConsistencyProof::from_text(&c.to_text()).unwrap(), c);
        let empty = ConsistencyProof {
            old: 4,
            new: 4,
            hashes: vec![],
        };
        assert_eq!(
            ConsistencyProof::from_text(&empty.to_text()).unwrap(),
            empty
        );
    }

    #[test]
    fn text_rejects_malformed() {
        let good = InclusionProof {
            index: 1,
            size: 2,
            hashes: vec![leaf_hash(b"a")],
        }
        .to_text();
        assert!(InclusionProof::from_text(good.trim_end()).is_err()); // no final newline
        assert!(InclusionProof::from_text(&good.replace("index 1", "index 01")).is_err());
        assert!(InclusionProof::from_text(&good.replace("index 1", "index +1")).is_err());
        assert!(InclusionProof::from_text(&good.replace("size 2", "size  2")).is_err());
        assert!(InclusionProof::from_text(&format!("{good}\n")).is_err()); // blank line
        assert!(InclusionProof::from_text(&good.replace("inclusion", "consistency")).is_err());
        assert!(ConsistencyProof::from_text(&good).is_err());
        let too_many = format!(
            "{INCLUSION_HEADER}\nindex 0\nsize 1\n{}",
            format!("{}\n", leaf_hash(b"x").to_base64()).repeat(MAX_PROOF_HASHES + 1)
        );
        assert!(InclusionProof::from_text(&too_many).is_err());
    }

    #[test]
    fn decimal_parsing() {
        assert_eq!(parse_decimal("0"), Some(0));
        assert_eq!(parse_decimal("18446744073709551615"), Some(u64::MAX));
        assert_eq!(parse_decimal("18446744073709551616"), None);
        assert_eq!(parse_decimal("00"), None);
        assert_eq!(parse_decimal(""), None);
        assert_eq!(parse_decimal("-1"), None);
        assert_eq!(parse_decimal(" 1"), None);
    }

    #[test]
    fn single_leaf_tree() {
        let l = leaf_hash(b"only");
        verify_inclusion(0, 1, &l, &[], &l).unwrap();
        assert!(verify_inclusion(0, 1, &l, &[l], &l).is_err());
        assert!(verify_inclusion(1, 1, &l, &[], &l).is_err());
    }
}
