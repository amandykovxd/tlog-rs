//! Inclusion proof verification (RFC 9162 section 2.1.3.2) and a small
//! text encoding for proofs.
//!
//! Verification is implemented directly from the RFC 9162 algorithms, plus
//! the explicit pre-checks that the RFC leaves to the caller (index below
//! size). The behaviour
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

const INCLUSION_HEADER: &str = "tlog-rs inclusion proof v1";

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
