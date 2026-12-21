//! Witness policies in the C2SP `tlog-policy` format
//! (<https://c2sp.org/tlog-policy>): which logs to trust, and which witness
//! cosignatures their checkpoints need.
//!
//! ```text
//! log <vkey> [<url>]
//! witness <name> <vkey> [<url>]
//! group <name> <k|all|any> <member>...
//! quorum <name|none>
//! ```
//!
//! A checkpoint satisfies a policy if it is signed by one of the logs and
//! its verified cosignatures satisfy the quorum: a single witness, or a
//! group of which at least `k` members (witnesses or other groups) are
//! satisfied. A log that shows different trees to different clients then
//! needs a quorum of witnesses to cosign both, which honest witnesses
//! refuse to do.
//!
//! ```
//! use tlog_rs::checkpoint::Checkpoint;
//! use tlog_rs::hash::Hash;
//! use tlog_rs::note::{Cosigner, Signer};
//! use tlog_rs::policy::{Policy, Quorum};
//!
//! let log = Signer::from_seed("example.com/log", &[1; 32])?;
//! let w: Vec<Cosigner> = (1..=3u8)
//!     .map(|i| Cosigner::from_seed(&format!("witness.example/w{i}"), &[i + 1; 32]))
//!     .collect::<Result<_, _>>()?;
//!
//! // Checkpoints of the log need cosignatures from two of the three witnesses.
//! let quorum = Quorum::at_least(2, w.iter().map(Cosigner::verifier));
//! let policy = Policy::new(vec![log.verifier()], quorum)?;
//!
//! let cp = Checkpoint {
//!     origin: "example.com/log".into(),
//!     size: 0,
//!     root: Hash::EMPTY,
//!     extensions: vec![],
//! };
//! let mut note = cp.sign(&[&log])?;
//! note.push_str(&cp.cosign(&w[0], 1_700_000_000)?);
//! assert!(policy.open_checkpoint(note.as_bytes(), None).is_err());
//! note.push_str(&cp.cosign(&w[2], 1_700_000_001)?);
//! assert_eq!(policy.open_checkpoint(note.as_bytes(), None)?.checkpoint, cp);
//!
//! // The same policy as a file.
//! let file = format!(
//!     "log {}\nwitness w1 {}\nwitness w2 {}\nwitness w3 {}\ngroup all-of-us 2 w1 w2 w3\nquorum all-of-us\n",
//!     log.verifier().to_vkey(),
//!     w[0].verifier().to_vkey(),
//!     w[1].verifier().to_vkey(),
//!     w[2].verifier().to_vkey(),
//! );
//! assert_eq!(Policy::parse(&file)?, policy);
//! # Ok::<(), tlog_rs::Error>(())
//! ```

use std::collections::{HashMap, HashSet};

use crate::checkpoint::{Checkpoint, SignedCheckpoint};
use crate::error::{Error, Result};
use crate::note::{self, NoteSignature, SignatureType, Verifier};
use crate::proof::parse_decimal;

/// Most logs a policy may list.
pub const MAX_LOGS: usize = 256;
/// Most witnesses a policy may list.
pub const MAX_WITNESSES: usize = 256;
/// Most groups a policy may define.
pub const MAX_GROUPS: usize = 256;

fn invalid(what: impl std::fmt::Display) -> Error {
    Error::Malformed(format!("policy: {what}"))
}

/// Quotes a name or keyword from a policy file for an error message.
fn show(b: &[u8]) -> String {
    format!("{:?}", String::from_utf8_lossy(b))
}

/// Which witness cosignatures a checkpoint needs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Quorum {
    /// No cosignatures (`quorum none`).
    None,
    /// A cosignature from this witness, whose key must be a cosignature key
    /// ([`SignatureType::Ed25519Cosignature`]).
    Witness(Verifier),
    /// At least `threshold` of `members` must be satisfied.
    Group {
        /// How many members must be satisfied, from 1 to `members.len()`.
        threshold: usize,
        /// Witnesses and nested groups.
        members: Vec<Quorum>,
    },
}

impl Quorum {
    /// A group that cosignatures from at least `k` of `witnesses` satisfy.
    pub fn at_least(k: usize, witnesses: impl IntoIterator<Item = Verifier>) -> Quorum {
        Quorum::Group {
            threshold: k,
            members: witnesses.into_iter().map(Quorum::Witness).collect(),
        }
    }

    /// Every witness key in the quorum.
    pub fn witnesses(&self) -> Vec<&Verifier> {
        let mut out = Vec::new();
        self.collect_witnesses(&mut out);
        out
    }

    fn collect_witnesses<'a>(&'a self, out: &mut Vec<&'a Verifier>) {
        match self {
            Quorum::None => {}
            Quorum::Witness(v) => out.push(v),
            Quorum::Group { members, .. } => {
                for m in members {
                    m.collect_witnesses(out);
                }
            }
        }
    }

    /// Whether the verified signatures `sigs` satisfy the quorum.
    fn satisfied_by(&self, sigs: &[NoteSignature]) -> bool {
        match self {
            Quorum::None => true,
            Quorum::Witness(v) => sigs
                .iter()
                .any(|s| s.name == v.name() && s.hash == v.key_hash()),
            Quorum::Group { threshold, members } => {
                members.iter().filter(|m| m.satisfied_by(sigs)).count() >= *threshold
            }
        }
    }
}

/// Checks `v` against the keys already in a policy. C2SP forbids listing
/// the same public key twice as a log or twice as a witness, even under
/// different names; keys with the same name and key hash would claim the
/// same signature lines. (Log and witness keys have different signature
/// types, checked before this.)
fn check_distinct(keys: &[&Verifier], v: &Verifier) -> std::result::Result<(), String> {
    for k in keys {
        if k.signature_type() == v.signature_type() && k.public_key() == v.public_key() {
            return Err(format!(
                "{} and {} have the same public key",
                k.name(),
                v.name()
            ));
        }
        if k.name() == v.name() && k.key_hash() == v.key_hash() {
            return Err(format!(
                "two keys named {} have the same key hash",
                v.name()
            ));
        }
    }
    Ok(())
}

fn check_log_key(v: &Verifier) -> std::result::Result<(), String> {
    if v.signature_type() != SignatureType::Ed25519 {
        return Err(format!(
            "log key {} is not an Ed25519 (type 0x01) key",
            v.name()
        ));
    }
    Ok(())
}

fn check_witness_key(v: &Verifier) -> std::result::Result<(), String> {
    if v.signature_type() != SignatureType::Ed25519Cosignature {
        return Err(format!(
            "witness key {} is not a cosignature (type 0x04) key",
            v.name()
        ));
    }
    Ok(())
}

/// Validates a quorum tree, collecting its witness keys into `keys`.
struct QuorumCheck<'a> {
    keys: Vec<&'a Verifier>,
    witnesses: usize,
    groups: usize,
}

impl<'a> QuorumCheck<'a> {
    fn check(&mut self, q: &'a Quorum, top: bool) -> Result<()> {
        match q {
            Quorum::None if top => Ok(()),
            Quorum::None => Err(invalid("\"none\" cannot be a group member")),
            Quorum::Witness(v) => {
                self.witnesses += 1;
                if self.witnesses > MAX_WITNESSES {
                    return Err(invalid("too many witnesses"));
                }
                check_witness_key(v).map_err(invalid)?;
                check_distinct(&self.keys, v).map_err(invalid)?;
                self.keys.push(v);
                Ok(())
            }
            Quorum::Group { threshold, members } => {
                self.groups += 1;
                if self.groups > MAX_GROUPS {
                    return Err(invalid("too many groups"));
                }
                if *threshold == 0 || *threshold > members.len() {
                    return Err(invalid(format!(
                        "group threshold {threshold} is not between 1 and {}",
                        members.len()
                    )));
                }
                for m in members {
                    self.check(m, false)?;
                }
                Ok(())
            }
        }
    }
}

/// A set of trusted logs and the witness cosignatures their checkpoints
/// need.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Policy {
    logs: Vec<Verifier>,
    quorum: Quorum,
}

impl Policy {
    /// Builds a policy from log keys (Ed25519, type `0x01`) and a quorum
    /// over witness keys (cosignature keys, type `0x04`).
    ///
    /// Fails if a key has the wrong type, if the same public key appears
    /// twice as a log or twice as a witness, if two keys have the same
    /// name and key hash, if a group threshold is not between 1 and the
    /// number of members, if [`Quorum::None`] is a group member, or if the
    /// policy has more than [`MAX_LOGS`] logs, [`MAX_WITNESSES`] witnesses
    /// or [`MAX_GROUPS`] groups.
    pub fn new(logs: Vec<Verifier>, quorum: Quorum) -> Result<Policy> {
        if logs.len() > MAX_LOGS {
            return Err(invalid("too many logs"));
        }
        let mut check = QuorumCheck {
            keys: Vec::new(),
            witnesses: 0,
            groups: 0,
        };
        for l in &logs {
            check_log_key(l).map_err(invalid)?;
            check_distinct(&check.keys, l).map_err(invalid)?;
            check.keys.push(l);
        }
        check.check(&quorum, true)?;
        Ok(Policy { logs, quorum })
    }

    /// Parses a policy file in the C2SP `tlog-policy` format.
    ///
    /// Log keys must be Ed25519 vkeys (type `0x01`) and witness keys
    /// cosignature vkeys (type `0x04`). URLs are allowed and ignored.
    /// Witnesses and groups that the quorum does not use are checked but
    /// otherwise ignored. As C2SP requires, the only control characters
    /// allowed are tab and newline (so no `\r\n` line endings), and other
    /// non-ASCII bytes are opaque: names need not be UTF-8 and are compared
    /// byte for byte. The checks of [`Policy::new`] apply.
    pub fn parse(text: impl AsRef<[u8]>) -> Result<Policy> {
        let text = text.as_ref();
        let mut logs: Vec<Verifier> = Vec::new();
        let mut witness_keys: Vec<Verifier> = Vec::new();
        let mut names: HashMap<&[u8], Quorum> = HashMap::new();
        let mut members: HashSet<&[u8]> = HashSet::new();
        let mut groups = 0;
        let mut quorum: Option<Quorum> = None;
        for (i, line) in text.split(|&b| b == b'\n').enumerate() {
            let err = |what: String| invalid(format!("line {}: {what}", i + 1));
            if let Some(&b) = line
                .iter()
                .find(|&&b| (b < 0x20 && b != b'\t') || b == 0x7f)
            {
                return Err(err(if b == b'\r' {
                    "carriage return (lines must end in \\n only)".into()
                } else {
                    format!("control character 0x{b:02x}")
                }));
            }
            let fields: Vec<&[u8]> = line
                .split(|&b| b == b' ' || b == b'\t')
                .filter(|f| !f.is_empty())
                .collect();
            let Some((&keyword, args)) = fields.split_first() else {
                continue;
            };
            if keyword.starts_with(b"#") {
                continue;
            }
            let define = |name: &[u8]| {
                if name == b"none" {
                    Err(err("\"none\" is reserved".into()))
                } else if names.contains_key(name) {
                    Err(err(format!("{} is already defined", show(name))))
                } else {
                    Ok(())
                }
            };
            let vkey = |key: &[u8]| {
                let key = std::str::from_utf8(key)
                    .map_err(|_| err("verifier key is not valid UTF-8".into()))?;
                Verifier::from_vkey(key).map_err(|e| err(format!("verifier key {key}: {e}")))
            };
            let all_keys = || logs.iter().chain(&witness_keys).collect::<Vec<_>>();
            match (keyword, args) {
                (b"log", [key] | [key, _]) => {
                    let v = vkey(key)?;
                    check_log_key(&v).map_err(err)?;
                    check_distinct(&all_keys(), &v).map_err(err)?;
                    if logs.len() == MAX_LOGS {
                        return Err(err("too many logs".into()));
                    }
                    logs.push(v);
                }
                (b"witness", [name, key] | [name, key, _]) => {
                    define(name)?;
                    let v = vkey(key)?;
                    check_witness_key(&v).map_err(err)?;
                    check_distinct(&all_keys(), &v).map_err(err)?;
                    if witness_keys.len() == MAX_WITNESSES {
                        return Err(err("too many witnesses".into()));
                    }
                    witness_keys.push(v.clone());
                    names.insert(name, Quorum::Witness(v));
                }
                (b"group", [name, k, list @ ..]) if !list.is_empty() => {
                    define(name)?;
                    let n = list.len();
                    let threshold = match *k {
                        b"all" => n,
                        b"any" => 1,
                        k => std::str::from_utf8(k)
                            .ok()
                            .and_then(parse_decimal)
                            .and_then(|k| usize::try_from(k).ok())
                            .filter(|k| (1..=n).contains(k))
                            .ok_or_else(|| {
                                err(format!("threshold {} is not between 1 and {n}", show(k)))
                            })?,
                    };
                    let mut group = Vec::with_capacity(n);
                    for &m in list {
                        if m == b"none" {
                            return Err(err("\"none\" cannot be a group member".into()));
                        }
                        let q = names
                            .get(m)
                            .ok_or_else(|| err(format!("{} is not defined above", show(m))))?;
                        if !members.insert(m) {
                            return Err(err(format!("{} is already a group member", show(m))));
                        }
                        group.push(q.clone());
                    }
                    groups += 1;
                    if groups > MAX_GROUPS {
                        return Err(err("too many groups".into()));
                    }
                    names.insert(
                        name,
                        Quorum::Group {
                            threshold,
                            members: group,
                        },
                    );
                }
                (b"quorum", [name]) => {
                    if quorum.is_some() {
                        return Err(err("more than one quorum line".into()));
                    }
                    quorum = Some(match *name {
                        b"none" => Quorum::None,
                        name => names
                            .get(name)
                            .cloned()
                            .ok_or_else(|| err(format!("{} is not defined above", show(name))))?,
                    });
                }
                (b"log" | b"witness" | b"group" | b"quorum", _) => {
                    return Err(err(format!(
                        "wrong number of fields after {}",
                        show(keyword)
                    )));
                }
                _ => return Err(err(format!("unknown keyword {}", show(keyword)))),
            }
        }
        let quorum = quorum.ok_or_else(|| invalid("no quorum line"))?;
        Policy::new(logs, quorum)
    }

    /// The trusted log keys.
    pub fn logs(&self) -> &[Verifier] {
        &self.logs
    }

    /// The cosignatures that checkpoints need.
    pub fn quorum(&self) -> &Quorum {
        &self.quorum
    }

    /// Parses a signed checkpoint and verifies it against the policy.
    ///
    /// The checkpoint must be signed by one of the logs, and the verified
    /// cosignatures from the quorum's witnesses must satisfy the quorum.
    /// Its origin must be `expected_origin` if given, and otherwise the key
    /// name of a log that signed it, as C2SP `tlog-policy` requires. (Some
    /// logs, such as the Go checksum database, use a key name that is not
    /// their origin; pass the origin for those.)
    ///
    /// As with [`note::open`], a signature that claims to come from one of
    /// the policy's keys but does not verify is an error, and cosignatures
    /// from other witnesses are reported as unverified. Cosignature
    /// timestamps are returned in the note's verified signatures; this
    /// function does not check them.
    pub fn open_checkpoint(
        &self,
        msg: &[u8],
        expected_origin: Option<&str>,
    ) -> Result<SignedCheckpoint> {
        if self.logs.is_empty() {
            return Err(Error::Verification("the policy lists no logs".into()));
        }
        let mut known = self.logs.clone();
        known.extend(self.quorum.witnesses().into_iter().cloned());
        let note = note::open(msg, &known)?;
        let checkpoint = Checkpoint::parse(&note.text)?;
        let signers: Vec<&Verifier> = self
            .logs
            .iter()
            .filter(|v| {
                note.verified
                    .iter()
                    .any(|s| s.name == v.name() && s.hash == v.key_hash())
            })
            .collect();
        if signers.is_empty() {
            return Err(Error::Verification(
                "checkpoint is not signed by any log in the policy".into(),
            ));
        }
        match expected_origin {
            Some(o) if checkpoint.origin != o => {
                return Err(Error::Verification(format!(
                    "checkpoint origin {:?} does not match expected {o:?}",
                    checkpoint.origin
                )));
            }
            None if !signers.iter().any(|v| v.name() == checkpoint.origin) => {
                return Err(Error::Verification(format!(
                    "checkpoint origin {:?} is not the key name of the log that signed it",
                    checkpoint.origin
                )));
            }
            _ => {}
        }
        if !self.quorum.satisfied_by(&note.verified) {
            let cosigners: Vec<&str> = note
                .verified
                .iter()
                .filter(|s| s.timestamp.is_some())
                .map(|s| s.name.as_str())
                .collect();
            return Err(Error::Verification(format!(
                "witness cosignatures do not satisfy the policy (verified: {})",
                if cosigners.is_empty() {
                    "none".to_owned()
                } else {
                    cosigners.join(", ")
                }
            )));
        }
        Ok(SignedCheckpoint { checkpoint, note })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::Hash;
    use crate::note::{Cosigner, Signer};
    use base64::{Engine as _, engine::general_purpose::STANDARD};

    fn log() -> Signer {
        Signer::from_seed("example.com/log", &[1; 32]).unwrap()
    }

    fn witness(name: &str) -> Cosigner {
        let mut seed = [0; 32];
        seed[..name.len()].copy_from_slice(name.as_bytes());
        Cosigner::from_seed(&format!("witness.example/{name}"), &seed).unwrap()
    }

    fn checkpoint() -> Checkpoint {
        Checkpoint {
            origin: "example.com/log".into(),
            size: 3,
            root: Hash::EMPTY,
            extensions: vec![],
        }
    }

    /// The checkpoint signed by the log and cosigned by `witnesses`.
    fn cosigned(witnesses: &[&str]) -> String {
        let cp = checkpoint();
        let mut note = cp.sign(&[&log()]).unwrap();
        for (i, w) in witnesses.iter().enumerate() {
            note.push_str(&cp.cosign(&witness(w), 1_700_000_000 + i as u64).unwrap());
        }
        note
    }

    fn vkey(w: &str) -> String {
        witness(w).verifier().to_vkey()
    }

    /// The example policy from the C2SP tlog-policy specification.
    fn spec_example() -> String {
        let mut p = format!("log {}\n\n", log().verifier().to_vkey());
        for w in ["X1", "X2", "X3"] {
            p += &format!("witness {w} {}\n", vkey(w));
        }
        p += "group X-witnesses 2 X1 X2 X3\n\n";
        for w in ["Y1", "Y2", "Y3"] {
            p += &format!("witness {w} {}\n", vkey(w));
        }
        p += "group Y-witnesses any Y1 Y2 Y3\n\ngroup X-and-Y all X-witnesses Y-witnesses\nquorum X-and-Y\n";
        p
    }

    #[test]
    fn spec_example_policy() {
        let p = Policy::parse(spec_example()).unwrap();
        let group =
            |k, names: &[&str]| Quorum::at_least(k, names.iter().map(|w| witness(w).verifier()));
        let want = Quorum::Group {
            threshold: 2,
            members: vec![group(2, &["X1", "X2", "X3"]), group(1, &["Y1", "Y2", "Y3"])],
        };
        assert_eq!(p.quorum(), &want);
        assert_eq!(p.logs(), &[log().verifier()]);
        assert_eq!(p.quorum().witnesses().len(), 6);

        for (cosigners, ok) in [
            (&["X1", "X3", "Y2"][..], true),
            (&["Y3", "X2", "X1", "Y1"], true),
            (&["X1", "Y1", "Y2", "Y3"], false),
            (&["X1", "X2", "X3"], false),
            (&[], false),
        ] {
            let note = cosigned(cosigners);
            let got = p.open_checkpoint(note.as_bytes(), None);
            assert_eq!(got.is_ok(), ok, "{cosigners:?}: {got:?}");
            if let Err(e) = got {
                assert!(matches!(e, Error::Verification(_)), "{e}");
            }
        }
        let sc = p
            .open_checkpoint(cosigned(&["X1", "X3", "Y2"]).as_bytes(), None)
            .unwrap();
        assert_eq!(sc.checkpoint, checkpoint());
        let times: Vec<_> = sc.note.verified.iter().map(|s| s.timestamp).collect();
        assert_eq!(
            times,
            [
                None,
                Some(1_700_000_000),
                Some(1_700_000_001),
                Some(1_700_000_002)
            ]
        );
    }

    #[test]
    fn parse_is_lenient_where_the_spec_allows() {
        let text = format!(
            "  # comment\n\t#comment\n\n \t \nlog\t{}  https://log.example/\n\
             witness  W1 {} https://w1.example/\n\
             witness \u{212a} {}\n\
             witness K {}\n\
             group unused any K\n\
             group g\t2 W1 \u{212a}  \n\
             quorum g",
            log().verifier().to_vkey(),
            vkey("W1"),
            vkey("W2"),
            vkey("W3"),
        );
        let p = Policy::parse(text.as_bytes()).unwrap();
        assert_eq!(
            p.quorum(),
            &Quorum::at_least(2, [witness("W1").verifier(), witness("W2").verifier()])
        );
        // Names (here a Kelvin sign and a K above) are compared byte for
        // byte and need not be UTF-8.
        let mut bytes = b"witness w\xe9 ".to_vec();
        bytes.extend_from_slice(vkey("W1").as_bytes());
        bytes.extend_from_slice(b"\nquorum w\xe9\n");
        assert!(std::str::from_utf8(&bytes).is_err());
        assert!(Policy::parse(&bytes).is_ok());
        // No logs is allowed when the log is known from elsewhere.
        let p = Policy::parse("quorum none\n").unwrap();
        assert!(p.logs().is_empty());
        assert_eq!(p.quorum(), &Quorum::None);
        // A key may be both a log and a witness: C2SP only forbids
        // duplicates within each role.
        let s = log();
        let as_witness = Verifier::new_cosignature(s.name(), *s.verifier().public_key());
        let as_witness = as_witness.unwrap().to_vkey();
        let text = format!(
            "log {}\nwitness w {as_witness}\nquorum w\n",
            s.verifier().to_vkey()
        );
        assert!(Policy::parse(text).is_ok());
    }

    #[test]
    fn parse_rejects_invalid_policies() {
        let log = log().verifier().to_vkey();
        let (w1, w2) = (vkey("W1"), vkey("W2"));
        let w1_renamed = Verifier::new_cosignature("other", *witness("W1").verifier().public_key())
            .unwrap()
            .to_vkey();
        let log_renamed = Verifier::new("other", *self::log().verifier().public_key())
            .unwrap()
            .to_vkey();
        let w1_as_log = Verifier::new("witness.example/W1", *witness("W1").verifier().public_key())
            .unwrap()
            .to_vkey();
        let cases = [
            (String::new(), "no quorum line"),
            ("# just a comment\n".into(), "no quorum line"),
            (
                "quorum none\nquorum none\n".into(),
                "line 2: more than one quorum line",
            ),
            ("quorom none\n".into(), "unknown keyword \"quorom\""),
            ("quorum\n".into(), "wrong number of fields"),
            ("quorum a b\n".into(), "wrong number of fields"),
            ("log\nquorum none\n".into(), "wrong number of fields"),
            (
                format!("log {log} url extra\nquorum none\n"),
                "wrong number of fields",
            ),
            (
                format!("witness {w1}\nquorum none\n"),
                "wrong number of fields",
            ),
            (
                format!("witness a {w1} url extra\nquorum none\n"),
                "wrong number of fields",
            ),
            (
                format!("witness a {w1}\ngroup g 1\nquorum g\n"),
                "wrong number of fields",
            ),
            (
                format!("witness a {w1}\ngroup g\nquorum g\n"),
                "wrong number of fields",
            ),
            ("quorum w\n".into(), "\"w\" is not defined above"),
            (
                format!("quorum a\nwitness a {w1}\n"),
                "line 1: \"a\" is not defined above",
            ),
            (
                format!("group g any a\nwitness a {w1}\nquorum g\n"),
                "\"a\" is not defined above",
            ),
            (
                format!("witness a {w1}\ngroup g any a none\nquorum g\n"),
                "cannot be a group member",
            ),
            (
                format!("witness none {w1}\nquorum none\n"),
                "\"none\" is reserved",
            ),
            (
                format!("witness a {w1}\ngroup none any a\nquorum a\n"),
                "\"none\" is reserved",
            ),
            (
                format!("witness a {w1}\nwitness a {w2}\nquorum a\n"),
                "\"a\" is already defined",
            ),
            (
                format!("witness a {w1}\ngroup a any a\nquorum a\n"),
                "\"a\" is already defined",
            ),
            (
                format!("witness a {w1}\ngroup g 2 a a\nquorum g\n"),
                "\"a\" is already a group member",
            ),
            (
                format!("witness a {w1}\ngroup g any a\ngroup h any a\nquorum h\n"),
                "line 3: \"a\" is already a group member",
            ),
            (
                format!("witness a {w1}\ngroup g 0 a\nquorum g\n"),
                "threshold \"0\" is not between 1 and 1",
            ),
            (
                format!("witness a {w1}\ngroup g 2 a\nquorum g\n"),
                "threshold \"2\"",
            ),
            (
                format!("witness a {w1}\ngroup g 01 a\nquorum g\n"),
                "threshold \"01\"",
            ),
            (
                format!("witness a {w1}\ngroup g +1 a\nquorum g\n"),
                "threshold \"+1\"",
            ),
            (
                format!("witness a {w1}\ngroup g one a\nquorum g\n"),
                "threshold \"one\"",
            ),
            (
                format!("witness a {log}\nquorum a\n"),
                "is not a cosignature (type 0x04) key",
            ),
            (
                format!("log {w1}\nquorum none\n"),
                "is not an Ed25519 (type 0x01) key",
            ),
            (
                format!("log {log}\nlog {log_renamed}\nquorum none\n"),
                "have the same public key",
            ),
            (
                format!("witness a {w1}\nwitness b {w1_renamed}\nquorum a\n"),
                "have the same public key",
            ),
            (format!("log {w1_as_log}\nwitness a {w1}\nquorum a\n"), ""),
            (
                "log example.com+00000000+AQ==\nquorum none\n".into(),
                "line 1: verifier key",
            ),
            ("quorum none\r\n".into(), "line 1: carriage return"),
            (
                "quorum none\n\x0b\n".into(),
                "line 2: control character 0x0b",
            ),
            ("quorum none # comment\n".into(), "wrong number of fields"),
        ];
        for (text, want) in cases {
            match Policy::parse(&text) {
                Ok(_) if want.is_empty() => {}
                Ok(p) => panic!("{text:?} parsed as {p:?}"),
                Err(Error::Malformed(e)) if !want.is_empty() => {
                    assert!(
                        e.contains(want),
                        "{text:?}: {e:?} does not contain {want:?}"
                    )
                }
                Err(e) => panic!("{text:?}: {e}"),
            }
        }
    }

    #[test]
    fn new_checks_keys_and_groups() {
        let (w1, w2) = (witness("W1").verifier(), witness("W2").verifier());
        let logs = || vec![log().verifier()];
        assert!(Policy::new(logs(), Quorum::None).is_ok());
        assert!(Policy::new(vec![], Quorum::Witness(w1.clone())).is_ok());
        let bad = [
            (vec![w1.clone()], Quorum::None),
            (logs(), Quorum::Witness(log().verifier())),
            (logs(), Quorum::at_least(0, [w1.clone()])),
            (logs(), Quorum::at_least(3, [w1.clone(), w2.clone()])),
            (logs(), Quorum::at_least(1, [])),
            (logs(), Quorum::at_least(1, [w1.clone(), w1.clone()])),
            (
                logs(),
                Quorum::Group {
                    threshold: 1,
                    members: vec![Quorum::None],
                },
            ),
            (vec![log().verifier(), log().verifier()], Quorum::None),
        ];
        for (logs, quorum) in bad {
            assert!(
                matches!(
                    Policy::new(logs.clone(), quorum.clone()),
                    Err(Error::Malformed(_))
                ),
                "{logs:?} {quorum:?}"
            );
        }
    }

    #[test]
    fn limits() {
        let many: Vec<Verifier> = (0..=MAX_WITNESSES)
            .map(|i| {
                let mut seed = [9; 32];
                seed[..8].copy_from_slice(&(i as u64).to_be_bytes());
                Cosigner::from_seed(&format!("w{i}"), &seed)
                    .unwrap()
                    .verifier()
            })
            .collect();
        let logs = vec![log().verifier()];
        let (fits, over) = (&many[..MAX_WITNESSES], &many[..]);
        assert!(Policy::new(logs.clone(), Quorum::at_least(1, fits.to_vec())).is_ok());
        assert!(Policy::new(logs.clone(), Quorum::at_least(1, over.to_vec())).is_err());

        let file = |ws: &[Verifier]| {
            let mut p = String::new();
            for (i, w) in ws.iter().enumerate() {
                p += &format!("witness w{i} {}\n", w.to_vkey());
            }
            p + "quorum w0\n"
        };
        assert!(Policy::parse(file(fits)).is_ok());
        let e = Policy::parse(file(over)).unwrap_err().to_string();
        assert!(e.contains("too many witnesses"), "{e}");

        let groups = |n: usize| {
            let mut p = format!("witness w {}\ngroup g0 any w\n", many[0].to_vkey());
            for i in 1..n {
                p += &format!("group g{i} any g{}\n", i - 1);
            }
            p + &format!("quorum g{}\n", n - 1)
        };
        assert!(Policy::parse(groups(MAX_GROUPS)).is_ok());
        let e = Policy::parse(groups(MAX_GROUPS + 1))
            .unwrap_err()
            .to_string();
        assert!(e.contains("too many groups"), "{e}");
    }

    #[test]
    fn open_checkpoint_checks_logs_and_origins() {
        let w1 = witness("W1");
        let policy = Policy::new(vec![log().verifier()], Quorum::Witness(w1.verifier())).unwrap();
        let note = cosigned(&["W1"]);
        assert!(policy.open_checkpoint(note.as_bytes(), None).is_ok());
        assert!(
            policy
                .open_checkpoint(note.as_bytes(), Some("example.com/log"))
                .is_ok()
        );
        let err = |p: &Policy, note: &str, origin| match p.open_checkpoint(note.as_bytes(), origin)
        {
            Err(Error::Verification(e)) => e,
            other => panic!("{other:?}"),
        };
        assert!(err(&policy, &note, Some("example.com/other")).contains("does not match expected"));

        // Only the witness signed.
        let cosig = note.lines().last().unwrap().to_owned() + "\n";
        let only_cosig = format!("{}\n{cosig}", checkpoint().to_text());
        assert!(err(&policy, &only_cosig, None).contains("not signed by any log"));

        // A log key named differently from the origin needs an explicit origin.
        let other = Signer::from_seed("other-name", &[1; 32]).unwrap();
        let cp = checkpoint();
        let note = cp.sign(&[&other]).unwrap() + &cp.cosign(&w1, 1).unwrap();
        let p = Policy::new(vec![other.verifier()], Quorum::Witness(w1.verifier())).unwrap();
        assert!(err(&p, &note, None).contains("is not the key name of the log"));
        assert!(
            p.open_checkpoint(note.as_bytes(), Some("example.com/log"))
                .is_ok()
        );

        // Cosignatures from other witnesses do not count.
        let note = cosigned(&["W2"]);
        assert!(err(&policy, &note, None).contains("(verified: none)"));
        let p = Policy::new(vec![log().verifier()], Quorum::None).unwrap();
        let sc = p.open_checkpoint(note.as_bytes(), None).unwrap();
        assert_eq!(sc.note.unverified.len(), 1);

        // A bad cosignature from a policy witness rejects the checkpoint,
        // even when the other cosignature would satisfy the quorum.
        let either = Quorum::at_least(1, [witness("W1").verifier(), witness("W2").verifier()]);
        let either = Policy::new(vec![log().verifier()], either).unwrap();
        let note = cosigned(&["W2", "W1"]);
        assert!(either.open_checkpoint(note.as_bytes(), None).is_ok());
        let (head, last) = note.trim_end().rsplit_once(' ').unwrap();
        let mut blob = STANDARD.decode(last).unwrap();
        *blob.last_mut().unwrap() ^= 1;
        let corrupted = format!("{head} {}\n", STANDARD.encode(blob));
        assert!(
            err(&either, &corrupted, None)
                .contains("invalid signature for key witness.example/W1+")
        );

        let no_logs = Policy::new(vec![], Quorum::None).unwrap();
        assert!(err(&no_logs, &note, None).contains("lists no logs"));
    }

    /// The witness policy of the age keyserver's log, from
    /// `filippo.io/torchwood`, and a real checkpoint of that log cosigned
    /// by two of its three witnesses (see `tests/data/witness/README.md`).
    #[test]
    fn interop_keyserver_policy() {
        let policy = include_str!("../tests/data/witness/keyserver.geomys.org-policy.txt");
        let msg = include_str!("../tests/data/witness/keyserver.geomys.org-checkpoint.txt");
        let p = Policy::parse(policy).unwrap();
        assert_eq!(p.logs().len(), 1);
        assert_eq!(p.quorum().witnesses().len(), 3);
        let sc = p.open_checkpoint(msg.as_bytes(), None).unwrap();
        assert_eq!(sc.checkpoint.origin, "keyserver.geomys.org");
        assert_eq!(sc.checkpoint.size, 87);
        assert_eq!(sc.note.verified.len(), 3);

        // Without either cosignature, one of three is not enough.
        let lines: Vec<&str> = msg.split_inclusive('\n').collect();
        for drop in [lines.len() - 1, lines.len() - 2] {
            let fewer: String = lines
                .iter()
                .enumerate()
                .filter(|&(i, _)| i != drop)
                .map(|(_, l)| *l)
                .collect();
            let e = p.open_checkpoint(fewer.as_bytes(), None).unwrap_err();
            assert!(e.to_string().contains("do not satisfy the policy"), "{e}");
        }
        // Requiring all three witnesses fails: Mullvad did not cosign.
        let all = Policy::parse(policy.replace("group public 2 ", "group public all ")).unwrap();
        assert!(all.open_checkpoint(msg.as_bytes(), None).is_err());
    }
}
