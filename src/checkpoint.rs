//! Checkpoints (signed tree heads) in the C2SP `tlog-checkpoint` format
//! (<https://c2sp.org/tlog-checkpoint>):
//!
//! ```text
//! <origin>
//! <tree size, decimal>
//! <root hash, base64>
//! [extension lines...]
//! ```
//!
//! The checkpoint text is the body of a signed note (see [`crate::note`]).

use crate::error::{Error, Result};
use crate::hash::Hash;
use crate::note::{self, Note, Signer, Verifier};
use crate::proof::parse_decimal;

/// An unsigned tree head.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Checkpoint {
    /// Log identity; by convention a schema-less URL such as
    /// `example.com/log`.
    pub origin: String,
    /// Number of entries in the tree.
    pub size: u64,
    /// RFC 6962 root hash of the tree.
    pub root: Hash,
    /// Optional extension lines (opaque; each non-empty, without newline).
    pub extensions: Vec<String>,
}

fn malformed(what: &str) -> Error {
    Error::Malformed(format!("checkpoint: {what}"))
}

impl Checkpoint {
    /// Serialises the checkpoint body (always ends with a newline).
    pub fn to_text(&self) -> String {
        let mut s = format!(
            "{}\n{}\n{}\n",
            self.origin,
            self.size,
            self.root.to_base64()
        );
        for e in &self.extensions {
            s.push_str(e);
            s.push('\n');
        }
        s
    }

    /// Parses a checkpoint body (the text of a note, not the whole note).
    pub fn parse(text: &str) -> Result<Checkpoint> {
        let body = text
            .strip_suffix('\n')
            .ok_or_else(|| malformed("must end with a newline"))?;
        let mut lines = body.split('\n');
        let origin = lines.next().filter(|l| !l.is_empty());
        let origin = origin.ok_or_else(|| malformed("empty origin"))?;
        let size = lines
            .next()
            .and_then(parse_decimal)
            .ok_or_else(|| malformed("bad tree size"))?;
        let root = lines
            .next()
            .and_then(Hash::from_base64)
            .ok_or_else(|| malformed("bad root hash"))?;
        let mut extensions = Vec::new();
        for l in lines {
            if l.is_empty() {
                return Err(malformed("empty extension line"));
            }
            extensions.push(l.to_owned());
        }
        Ok(Checkpoint {
            origin: origin.to_owned(),
            size,
            root,
            extensions,
        })
    }

    /// Signs the checkpoint, returning the full signed note.
    pub fn sign(&self, signers: &[&Signer]) -> Result<String> {
        if self.origin.is_empty() || self.origin.contains('\n') {
            return Err(malformed("origin must be a single non-empty line"));
        }
        if self
            .extensions
            .iter()
            .any(|e| e.is_empty() || e.contains('\n'))
        {
            return Err(malformed("extension lines must be non-empty single lines"));
        }
        note::sign(&self.to_text(), signers)
    }
}

/// A checkpoint whose note signature has been verified.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedCheckpoint {
    /// The parsed checkpoint.
    pub checkpoint: Checkpoint,
    /// The verified note.
    pub note: Note,
}

/// Parses a signed checkpoint note and verifies it against `verifiers`.
///
/// If `expected_origin` is given, the checkpoint's origin must match it
/// exactly. (C2SP recommends that verifiers always check the origin; a
/// signature over a checkpoint for a different log proves nothing.)
pub fn open_checkpoint(
    msg: &[u8],
    verifiers: &[Verifier],
    expected_origin: Option<&str>,
) -> Result<SignedCheckpoint> {
    let note = note::open(msg, verifiers)?;
    let checkpoint = Checkpoint::parse(&note.text)?;
    if let Some(o) = expected_origin
        && checkpoint.origin != o
    {
        return Err(Error::Verification(format!(
            "checkpoint origin {:?} does not match expected {o:?}",
            checkpoint.origin
        )));
    }
    Ok(SignedCheckpoint { checkpoint, note })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::leaf_hash;

    fn cp() -> Checkpoint {
        Checkpoint {
            origin: "example.com/log".into(),
            size: 42,
            root: leaf_hash(b"x"),
            extensions: vec![],
        }
    }

    #[test]
    fn roundtrip() {
        let c = cp();
        assert_eq!(Checkpoint::parse(&c.to_text()).unwrap(), c);
        let mut c2 = cp();
        c2.extensions = vec!["ext one".into(), "ext two".into()];
        assert_eq!(Checkpoint::parse(&c2.to_text()).unwrap(), c2);
    }

    #[test]
    fn parse_rejects_malformed() {
        let t = cp().to_text();
        assert!(Checkpoint::parse(t.trim_end()).is_err());
        assert!(Checkpoint::parse(&format!("\n{t}")).is_err());
        assert!(Checkpoint::parse(&t.replace("\n42\n", "\n042\n")).is_err());
        assert!(Checkpoint::parse(&t.replace("\n42\n", "\n-1\n")).is_err());
        assert!(Checkpoint::parse(&format!("{t}\n")).is_err());
        assert!(Checkpoint::parse("origin\n1\n").is_err());
    }

    #[test]
    fn sign_and_open() {
        let s = Signer::from_seed("example.com/log", &[7; 32]).unwrap();
        let note = cp().sign(&[&s]).unwrap();
        let sc =
            open_checkpoint(note.as_bytes(), &[s.verifier()], Some("example.com/log")).unwrap();
        assert_eq!(sc.checkpoint, cp());
        assert!(open_checkpoint(note.as_bytes(), &[s.verifier()], Some("other")).is_err());
        let other = Signer::from_seed("example.com/log", &[8; 32]).unwrap();
        assert!(open_checkpoint(note.as_bytes(), &[other.verifier()], None).is_err());
    }

    /// A real checkpoint served by the Go checksum database
    /// (`https://sum.golang.org/latest`, fetched 2026-12-11), verified with
    /// the public key embedded in the Go toolchain
    /// (`cmd/go/internal/modfetch/key.go`). The note carries a second
    /// signature with a different algorithm, which must be reported as
    /// unverified rather than rejected.
    #[test]
    fn interop_sum_golang_org() {
        let msg = include_str!("../tests/data/sum.golang.org-checkpoint.txt");
        let v = Verifier::from_vkey(
            "sum.golang.org+033de0ae+Ac4zctda0e5eza+HJyk9SxEdh+s3Ux18htTTAD8OuAn8",
        )
        .unwrap();
        let sc = open_checkpoint(
            msg.as_bytes(),
            std::slice::from_ref(&v),
            Some("go.sum database tree"),
        )
        .unwrap();
        assert_eq!(sc.checkpoint.size, 73_374_886);
        assert_eq!(
            sc.checkpoint.root.to_base64(),
            "fvg6X/DViUS6xqCxg2rLNhpBMTXWMJKsQ8ChLAmBcbA="
        );
        assert_eq!(sc.note.verified.len(), 1);
        assert_eq!(sc.note.unverified.len(), 1);
        // Flipping one digit of the size breaks the signature.
        let tampered = msg.replace("73374886", "73374887");
        assert!(open_checkpoint(tampered.as_bytes(), &[v], None).is_err());
    }
}
