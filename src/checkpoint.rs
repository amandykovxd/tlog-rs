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
use crate::note::{self, Cosigner, Note, Signer, Verifier};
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
        self.check_lines()?;
        note::sign(&self.to_text(), signers)
    }

    /// Cosigns the checkpoint as `cosigner` at `timestamp` (seconds since
    /// the Unix epoch, at most 2^63 - 1) and returns the signature line, to
    /// be appended to the signed checkpoint note (C2SP `tlog-cosignature`).
    ///
    /// A cosignature states that the checkpoint is consistent with every
    /// other checkpoint of this log that the cosigner has signed, and that
    /// as of `timestamp` it is the largest one the cosigner has seen. This
    /// function checks neither: a witness first verifies a consistency
    /// proof from the last checkpoint it cosigned (C2SP `tlog-witness`).
    pub fn cosign(&self, cosigner: &Cosigner, timestamp: u64) -> Result<String> {
        self.check_lines()?;
        cosigner.cosign_text(&self.to_text(), timestamp)
    }

    fn check_lines(&self) -> Result<()> {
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
        Ok(())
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

    #[test]
    fn cosign_and_open() {
        let log = Signer::from_seed("example.com/log", &[7; 32]).unwrap();
        let w1 = Cosigner::from_seed("witness.example/w1", &[1; 32]).unwrap();
        let w2 = Cosigner::from_seed("witness.example/w2", &[2; 32]).unwrap();
        let mut c = cp();
        c.extensions = vec!["ext".into()];
        let mut note = c.sign(&[&log]).unwrap();
        note.push_str(&c.cosign(&w1, 1_700_000_000).unwrap());
        note.push_str(&c.cosign(&w2, 1_700_000_005).unwrap());

        // Cosignatures from keys that were not supplied are only reported.
        let sc = open_checkpoint(note.as_bytes(), &[log.verifier()], None).unwrap();
        assert_eq!(sc.checkpoint, c);
        assert_eq!((sc.note.verified.len(), sc.note.unverified.len()), (1, 2));
        let all = [log.verifier(), w1.verifier(), w2.verifier()];
        let sc = open_checkpoint(note.as_bytes(), &all, None).unwrap();
        let times: Vec<_> = sc.note.verified.iter().map(|s| s.timestamp).collect();
        assert_eq!(times, [None, Some(1_700_000_000), Some(1_700_000_005)]);

        // The cosignatures cover the extension lines.
        let tampered = note.replace("\next\n", "\nexu\n");
        assert!(open_checkpoint(tampered.as_bytes(), &[w1.verifier()], None).is_err());
        let mut bad = cp();
        bad.origin = "two\nlines".into();
        assert!(bad.cosign(&w1, 1).is_err());
        assert!(cp().cosign(&w1, 1 << 63).is_err());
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

    /// A real checkpoint of the age keyserver's log
    /// (`https://keyserver.geomys.org/tlog/checkpoint`, fetched 2026-12-21),
    /// signed by the log and cosigned by two public witnesses, verified with
    /// the keys from the log's published witness policy (see
    /// `tests/data/witness/README.md`).
    #[test]
    fn interop_witness_cosignatures() {
        let msg = include_str!("../tests/data/witness/keyserver.geomys.org-checkpoint.txt");
        let log = Verifier::from_vkey(
            "keyserver.geomys.org+16b31509+ARLJ+pmTj78HzTeBj04V+LVfB+GFAQyrg54CRIju7Nn8",
        )
        .unwrap();
        let witnesses = [
            "transparency.dev/DEV:witness-little-garden+d8042a87+BCtusOxINQNUTN5Oj8HObRkh2yHf/MwYaGX4CPdiVEPM",
            "witness.stagemole.eu+67f7aea0+BEqSG3yu9YrmcM3BHvQYTxwFj3uSWakQepafafpUqklv",
            "witness.navigli.sunlight.geomys.org+a3e00fe2+BNy/co4C1Hn1p+INwJrfUlgz7W55dSZReusH/GhUhJ/G",
        ]
        .map(|v| Verifier::from_vkey(v).unwrap());
        let mut known = vec![log];
        known.extend(witnesses.iter().cloned());
        let sc = open_checkpoint(msg.as_bytes(), &known, Some("keyserver.geomys.org")).unwrap();
        assert_eq!(sc.checkpoint.size, 87);
        let signers: Vec<_> = sc
            .note
            .verified
            .iter()
            .map(|s| (s.name.as_str(), s.timestamp))
            .collect();
        assert_eq!(
            signers,
            [
                ("keyserver.geomys.org", None),
                ("witness.navigli.sunlight.geomys.org", Some(1797855460)),
                (
                    "transparency.dev/DEV:witness-little-garden",
                    Some(1797855460)
                ),
            ]
        );
        assert!(sc.note.unverified.is_empty());
        // Changing the root hash breaks each cosignature.
        let tampered = msg.replace("PJRZgssz", "PJRZgssy");
        assert_ne!(tampered, msg);
        for w in [&witnesses[0], &witnesses[2]] {
            assert!(open_checkpoint(msg.as_bytes(), std::slice::from_ref(w), None).is_ok());
            assert!(matches!(
                open_checkpoint(tampered.as_bytes(), std::slice::from_ref(w), None),
                Err(Error::Verification(_))
            ));
        }
    }

    /// A checkpoint cosigned by two Armored Witness devices on 2024-10-23,
    /// from the transparency-dev/distributor README. The witnesses publish
    /// type 0x01 vkeys (distributor `config/witnesses-prod.yaml`) but sign
    /// type 0x04 cosignatures, so the keys are converted.
    #[test]
    fn interop_armored_witness() {
        let msg = include_str!("../tests/data/witness/armored-witness-ci-3-checkpoint.txt");
        let log = Verifier::from_vkey(
            "transparency.dev-aw-ftlog-ci-3+3f689522+Aa1Eifq6rRC8qiK+bya07yV1fXyP156pEMsX7CFBC6gg",
        )
        .unwrap();
        let published = [
            "ArmoredWitness-weathered-rain+ea3d386d+AWLblKp5JuiyrgRh6ev2nNJ5XAd+sc/mM2D2HW/b4d5S",
            "ArmoredWitness-floral-sky+504ec40f+AekCmTmKTTnQMNqIigkj7PFnhogawSJD23PJ8M8qLYDm",
        ]
        .map(|v| Verifier::from_vkey(v).unwrap());
        // As published, the keys match no signature line.
        assert!(open_checkpoint(msg.as_bytes(), &published, None).is_err());
        let witnesses = published
            .iter()
            .map(|v| Verifier::new_cosignature(v.name(), *v.public_key()).unwrap());
        let mut known = vec![log];
        known.extend(witnesses);
        let origin = "transparency.dev/armored-witness/firmware_transparency/ci/3";
        let sc = open_checkpoint(msg.as_bytes(), &known, Some(origin)).unwrap();
        assert_eq!(sc.checkpoint.size, 59);
        // The distributor README shows these as 2024-10-23T16:48:23+01:00
        // and 2024-10-23T16:48:19+01:00.
        let times: Vec<_> = sc.note.verified.iter().map(|s| s.timestamp).collect();
        assert_eq!(times, [None, Some(1729698503), Some(1729698499)]);
    }
}
