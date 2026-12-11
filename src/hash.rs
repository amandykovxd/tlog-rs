//! RFC 6962 / RFC 9162 Merkle tree hashing with SHA-256.
//!
//! Leaves and interior nodes are hashed with distinct one-byte prefixes so
//! that a leaf can never be confused with an interior node (second-preimage
//! protection, RFC 6962 section 2.1):
//!
//! ```text
//! MTH({})       = SHA-256()
//! leaf hash     = SHA-256(0x00 || entry)
//! interior node = SHA-256(0x01 || left || right)
//! ```

use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use sha2::{Digest, Sha256};

/// Size of a SHA-256 digest in bytes.
pub const HASH_SIZE: usize = 32;

/// A SHA-256 Merkle tree hash.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct Hash(pub [u8; HASH_SIZE]);

impl Hash {
    /// Root hash of the empty tree: `SHA-256("")`.
    pub const EMPTY: Hash = Hash([
        0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9,
        0x24, 0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52,
        0xb8, 0x55,
    ]);

    /// Returns the raw digest bytes.
    pub fn as_bytes(&self) -> &[u8; HASH_SIZE] {
        &self.0
    }

    /// Builds a hash from a slice, which must be exactly [`HASH_SIZE`] bytes.
    pub fn from_slice(b: &[u8]) -> Option<Hash> {
        <[u8; HASH_SIZE]>::try_from(b).ok().map(Hash)
    }

    /// Lowercase hexadecimal encoding.
    pub fn to_hex(&self) -> String {
        use fmt::Write as _;
        let mut s = String::with_capacity(HASH_SIZE * 2);
        for b in self.0 {
            let _ = write!(s, "{b:02x}");
        }
        s
    }

    /// Parses a 64-character hexadecimal string (either case).
    pub fn from_hex(s: &str) -> Option<Hash> {
        let s = s.as_bytes();
        if s.len() != HASH_SIZE * 2 {
            return None;
        }
        let mut out = [0u8; HASH_SIZE];
        for (i, pair) in s.as_chunks::<2>().0.iter().enumerate() {
            let hi = (pair[0] as char).to_digit(16)?;
            let lo = (pair[1] as char).to_digit(16)?;
            out[i] = (hi * 16 + lo) as u8;
        }
        Some(Hash(out))
    }

    /// Standard (padded) base64 encoding, as used in checkpoints.
    pub fn to_base64(&self) -> String {
        STANDARD.encode(self.0)
    }

    /// Parses standard padded base64 that decodes to exactly 32 bytes.
    pub fn from_base64(s: &str) -> Option<Hash> {
        // A 32-byte value is always 44 characters of padded base64; checking
        // first bounds the work done on hostile input.
        if s.len() != 44 {
            return None;
        }
        let v = STANDARD.decode(s).ok()?;
        Hash::from_slice(&v)
    }
}

impl fmt::Debug for Hash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Hash({})", self.to_hex())
    }
}

impl fmt::Display for Hash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

/// `SHA-256(0x00 || data)`: the hash of a log entry.
pub fn leaf_hash(data: &[u8]) -> Hash {
    let mut h = Sha256::new();
    h.update([0x00]);
    h.update(data);
    Hash(h.finalize().into())
}

/// `SHA-256(0x01 || left || right)`: the hash of an interior node.
pub fn node_hash(left: &Hash, right: &Hash) -> Hash {
    let mut h = Sha256::new();
    h.update([0x01]);
    h.update(left.0);
    h.update(right.0);
    Hash(h.finalize().into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_root_is_sha256_of_nothing() {
        assert_eq!(Hash::EMPTY, Hash(Sha256::digest([]).into()));
    }

    #[test]
    fn hex_roundtrip() {
        let h = leaf_hash(b"hello");
        assert_eq!(Hash::from_hex(&h.to_hex()), Some(h));
        assert_eq!(Hash::from_hex(&h.to_hex().to_uppercase()), Some(h));
        assert_eq!(Hash::from_hex("00"), None);
        assert_eq!(Hash::from_hex(&"zz".repeat(32)), None);
    }

    #[test]
    fn base64_roundtrip_and_strictness() {
        let h = leaf_hash(b"hello");
        assert_eq!(Hash::from_base64(&h.to_base64()), Some(h));
        // Unpadded or wrong-length input is rejected.
        assert_eq!(Hash::from_base64(h.to_base64().trim_end_matches('=')), None);
        assert_eq!(Hash::from_base64("AAAA"), None);
    }

    #[test]
    fn leaf_and_node_are_domain_separated() {
        // A leaf whose content is the concatenation of two hashes must not
        // collide with the interior node built from those hashes.
        let a = leaf_hash(b"a");
        let b = leaf_hash(b"b");
        let mut concat = Vec::new();
        concat.extend_from_slice(&a.0);
        concat.extend_from_slice(&b.0);
        assert_ne!(leaf_hash(&concat), node_hash(&a, &b));
    }
}
