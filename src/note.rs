//! Signed notes, as specified by C2SP `signed-note`
//! (<https://c2sp.org/signed-note>) and implemented by Go's
//! `golang.org/x/mod/sumdb/note`, with Ed25519 signatures and Ed25519
//! checkpoint cosignatures (C2SP `tlog-cosignature`,
//! <https://c2sp.org/tlog-cosignature>).
//!
//! A note is UTF-8 text ending in a newline, followed by a blank line and
//! one or more signature lines:
//!
//! ```text
//! <text, ending in \n>
//!
//! — <key name> <base64(key hash (4 bytes, big endian) || signature)>
//! ```
//!
//! The key hash is the first four bytes of
//! `SHA-256(name || "\n" || type || ed25519 public key)`, where the type
//! byte is one of the two implemented signature types:
//!
//! * `0x01` ([`SignatureType::Ed25519`]): an Ed25519 signature over the note
//!   text. Logs sign their checkpoints this way.
//! * `0x04` ([`SignatureType::Ed25519Cosignature`]): a timestamped checkpoint
//!   cosignature, as made by witnesses. The signature is an 8-byte
//!   big-endian timestamp (seconds since the Unix epoch, at most 2^63 - 1)
//!   followed by an Ed25519 signature over
//!
//!   ```text
//!   cosignature/v1
//!   time <timestamp, decimal>
//!   <note text>
//!   ```
//!
//! Signatures from keys the caller does not know (including other
//! algorithms) are returned as unverified and otherwise ignored, as the
//! spec requires.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use ed25519_dalek::{Signature as EdSignature, Signer as _, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};

use crate::error::{Error, Result};

const ALG_ED25519: u8 = 0x01;
const ALG_COSIGNATURE: u8 = 0x04;
/// Largest timestamp a cosignature may carry (2^63 - 1).
const MAX_TIMESTAMP: u64 = i64::MAX as u64;
/// Cosigner names are also limited to 255 bytes (C2SP `tlog-cosignature`).
const MAX_COSIGNER_NAME: usize = 255;
const SIG_PREFIX: &str = "\u{2014} "; // em dash + space
/// Notes with more signature lines than this are rejected without
/// verifying anything (same limit as the Go implementation).
pub const MAX_SIGNATURES: usize = 100;

fn malformed(what: &str) -> Error {
    Error::Malformed(format!("note: {what}"))
}

/// Key names must be non-empty UTF-8 with no whitespace and no `+`.
pub fn is_valid_key_name(name: &str) -> bool {
    !name.is_empty() && !name.contains(char::is_whitespace) && !name.contains('+')
}

fn key_hash(name: &str, alg_and_key: &[u8]) -> u32 {
    let mut h = Sha256::new();
    h.update(name.as_bytes());
    h.update(b"\n");
    h.update(alg_and_key);
    let d = h.finalize();
    u32::from_be_bytes([d[0], d[1], d[2], d[3]])
}

fn ed25519_key_hash(name: &str, kind: SignatureType, key: &VerifyingKey) -> u32 {
    let mut b = [0u8; 33];
    b[0] = kind.id();
    b[1..].copy_from_slice(key.as_bytes());
    key_hash(name, &b)
}

/// Checks a key name, which for cosigners is also limited in length.
fn check_key_name(name: &str, kind: SignatureType) -> Result<()> {
    let too_long = kind == SignatureType::Ed25519Cosignature && name.len() > MAX_COSIGNER_NAME;
    if !is_valid_key_name(name) || too_long {
        return Err(malformed("invalid key name"));
    }
    Ok(())
}

/// The signature algorithm of a note key, identified in key hashes and
/// verifier keys by its type byte.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SignatureType {
    /// Ed25519 over the note text (type `0x01`). Logs sign checkpoints with
    /// this type.
    Ed25519,
    /// Timestamped Ed25519 checkpoint cosignature, C2SP `tlog-cosignature`
    /// (type `0x04`). Witnesses cosign checkpoints with this type.
    Ed25519Cosignature,
}

impl SignatureType {
    fn id(self) -> u8 {
        match self {
            SignatureType::Ed25519 => ALG_ED25519,
            SignatureType::Ed25519Cosignature => ALG_COSIGNATURE,
        }
    }

    fn from_id(id: u8) -> Option<SignatureType> {
        match id {
            ALG_ED25519 => Some(SignatureType::Ed25519),
            ALG_COSIGNATURE => Some(SignatureType::Ed25519Cosignature),
            _ => None,
        }
    }
}

/// The message an Ed25519 cosignature signs (`cosignature/v1`).
fn cosigned_message(timestamp: u64, text: &str) -> Vec<u8> {
    format!("cosignature/v1\ntime {timestamp}\n{text}").into_bytes()
}

/// Splits a cosignature into its timestamp and Ed25519 signature, checking
/// the length and the timestamp range.
fn split_cosignature(sig: &[u8]) -> Option<(u64, &[u8])> {
    if sig.len() != 8 + 64 {
        return None;
    }
    let (ts, sig) = sig.split_first_chunk::<8>()?;
    let ts = u64::from_be_bytes(*ts);
    (ts <= MAX_TIMESTAMP).then_some((ts, sig))
}

fn verify_ed25519(key: &VerifyingKey, msg: &[u8], sig: &[u8]) -> bool {
    let Ok(sig) = EdSignature::from_slice(sig) else {
        return false;
    };
    key.verify_strict(msg, &sig).is_ok()
}

/// Splits `<hash hex8>+<base64>` and checks the key-hash format.
fn parse_hash_and_key(rest: &str) -> Option<(u32, Vec<u8>)> {
    let (hash16, key64) = rest.split_once('+')?;
    if hash16.len() != 8 || !hash16.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let hash = u32::from_str_radix(hash16, 16).ok()?;
    let key = STANDARD.decode(key64).ok()?;
    Some((hash, key))
}

fn random_seed() -> Result<[u8; 32]> {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed)
        .map_err(|e| Error::Io(std::io::Error::other(format!("getrandom: {e}"))))?;
    Ok(seed)
}

/// Parses `PRIVATE+KEY+<name>+<hash>+<base64(type||seed)>` for one type.
fn parse_skey(skey: &str, kind: SignatureType) -> Result<(&str, u32, [u8; 32])> {
    let bad = || malformed("invalid signer key");
    let rest = skey.strip_prefix("PRIVATE+KEY+").ok_or_else(bad)?;
    let (name, rest) = rest.split_once('+').ok_or_else(bad)?;
    let (hash, key) = parse_hash_and_key(rest).ok_or_else(bad)?;
    if key.first() != Some(&kind.id()) {
        return Err(malformed("unsupported signer key algorithm"));
    }
    let seed: [u8; 32] = key[1..].try_into().map_err(|_| bad())?;
    Ok((name, hash, seed))
}

fn encode_skey(name: &str, hash: u32, kind: SignatureType, key: &SigningKey) -> String {
    let mut b = vec![kind.id()];
    b.extend_from_slice(key.as_bytes());
    format!("PRIVATE+KEY+{name}+{hash:08x}+{}", STANDARD.encode(b))
}

fn push_signature_line(out: &mut String, name: &str, blob: &[u8]) {
    out.push_str(SIG_PREFIX);
    out.push_str(name);
    out.push(' ');
    out.push_str(&STANDARD.encode(blob));
    out.push('\n');
}

/// A note verifier: a key name, signature type and Ed25519 public key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Verifier {
    name: String,
    hash: u32,
    kind: SignatureType,
    key: VerifyingKey,
}

impl Verifier {
    /// Parses a verifier key of the form `<name>+<hash>+<base64(type||pubkey)>`
    /// with type `0x01` (Ed25519) or `0x04` (Ed25519 cosignature).
    pub fn from_vkey(vkey: &str) -> Result<Verifier> {
        let bad = || malformed("invalid verifier key");
        let (name, rest) = vkey.split_once('+').ok_or_else(bad)?;
        let (hash, key) = parse_hash_and_key(rest).ok_or_else(bad)?;
        if !is_valid_key_name(name) || key.is_empty() {
            return Err(bad());
        }
        if key_hash(name, &key) != hash {
            return Err(malformed("verifier key hash does not match key"));
        }
        let kind = SignatureType::from_id(key[0])
            .ok_or_else(|| malformed("unsupported verifier key algorithm"))?;
        let pk: [u8; 32] = key[1..].try_into().map_err(|_| bad())?;
        let key = VerifyingKey::from_bytes(&pk).map_err(|_| bad())?;
        Verifier::with_type(name, kind, key)
    }

    /// Builds an Ed25519 (type `0x01`) verifier from a name and raw public
    /// key.
    pub fn new(name: &str, key: VerifyingKey) -> Result<Verifier> {
        Verifier::with_type(name, SignatureType::Ed25519, key)
    }

    /// Builds an Ed25519 cosignature (type `0x04`) verifier from a cosigner
    /// name and raw public key.
    ///
    /// Some witnesses publish their key as a type `0x01` vkey although they
    /// make cosignatures; `Verifier::new_cosignature(v.name(), *v.public_key())`
    /// converts such a key.
    pub fn new_cosignature(name: &str, key: VerifyingKey) -> Result<Verifier> {
        Verifier::with_type(name, SignatureType::Ed25519Cosignature, key)
    }

    fn with_type(name: &str, kind: SignatureType, key: VerifyingKey) -> Result<Verifier> {
        check_key_name(name, kind)?;
        Ok(Verifier {
            name: name.to_owned(),
            hash: ed25519_key_hash(name, kind, &key),
            kind,
            key,
        })
    }

    /// The key name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The 32-bit key hash that identifies this key in signature lines.
    pub fn key_hash(&self) -> u32 {
        self.hash
    }

    /// Whether this key signs notes or cosigns checkpoints.
    pub fn signature_type(&self) -> SignatureType {
        self.kind
    }

    /// The Ed25519 public key.
    pub fn public_key(&self) -> &VerifyingKey {
        &self.key
    }

    /// Encodes the verifier key as `<name>+<hash>+<base64>`.
    pub fn to_vkey(&self) -> String {
        let mut b = vec![self.kind.id()];
        b.extend_from_slice(self.key.as_bytes());
        format!("{}+{:08x}+{}", self.name, self.hash, STANDARD.encode(b))
    }

    /// Checks `sig`, a signature without its key hash, over the note `text`.
    fn verify(&self, text: &str, sig: &[u8]) -> bool {
        match self.kind {
            SignatureType::Ed25519 => verify_ed25519(&self.key, text.as_bytes(), sig),
            SignatureType::Ed25519Cosignature => match split_cosignature(sig) {
                Some((ts, sig)) => verify_ed25519(&self.key, &cosigned_message(ts, text), sig),
                None => false,
            },
        }
    }

    /// The timestamp of a signature that [`Verifier::verify`] accepted, if
    /// this is a cosignature key.
    fn timestamp(&self, sig: &[u8]) -> Option<u64> {
        match self.kind {
            SignatureType::Ed25519 => None,
            SignatureType::Ed25519Cosignature => split_cosignature(sig).map(|(ts, _)| ts),
        }
    }
}

/// A note signer: a key name and Ed25519 private key.
#[derive(Clone)]
pub struct Signer {
    name: String,
    hash: u32,
    key: SigningKey,
}

impl std::fmt::Debug for Signer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Signer")
            .field("name", &self.name)
            .field("hash", &format_args!("{:08x}", self.hash))
            .finish_non_exhaustive()
    }
}

impl Signer {
    /// Generates a fresh key pair using the operating system's CSPRNG.
    pub fn generate(name: &str) -> Result<Signer> {
        Signer::from_seed(name, &random_seed()?)
    }

    /// Builds a signer from a 32-byte Ed25519 seed.
    pub fn from_seed(name: &str, seed: &[u8; 32]) -> Result<Signer> {
        if !is_valid_key_name(name) {
            return Err(malformed("invalid key name"));
        }
        let key = SigningKey::from_bytes(seed);
        Ok(Signer {
            name: name.to_owned(),
            hash: ed25519_key_hash(name, SignatureType::Ed25519, &key.verifying_key()),
            key,
        })
    }

    /// Parses a signer key of the form
    /// `PRIVATE+KEY+<name>+<hash>+<base64(0x01||seed)>`.
    pub fn from_skey(skey: &str) -> Result<Signer> {
        let (name, hash, seed) = parse_skey(skey, SignatureType::Ed25519)?;
        let s = Signer::from_seed(name, &seed)?;
        if s.hash != hash {
            return Err(malformed("signer key hash does not match key"));
        }
        Ok(s)
    }

    /// Encodes the private key as `PRIVATE+KEY+<name>+<hash>+<base64>`.
    pub fn to_skey(&self) -> String {
        encode_skey(&self.name, self.hash, SignatureType::Ed25519, &self.key)
    }

    /// The matching verifier.
    pub fn verifier(&self) -> Verifier {
        Verifier {
            name: self.name.clone(),
            hash: self.hash,
            kind: SignatureType::Ed25519,
            key: self.key.verifying_key(),
        }
    }

    /// The key name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The 32-bit key hash.
    pub fn key_hash(&self) -> u32 {
        self.hash
    }
}

/// A cosigner (witness) key: a name and Ed25519 private key that makes
/// timestamped checkpoint cosignatures (signature type `0x04`), see
/// [`Checkpoint::cosign`](crate::checkpoint::Checkpoint::cosign).
///
/// The signed message does not include the cosigner name, so C2SP requires
/// a separate key for every cosigner name.
#[derive(Clone)]
pub struct Cosigner {
    name: String,
    hash: u32,
    key: SigningKey,
}

impl std::fmt::Debug for Cosigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Cosigner")
            .field("name", &self.name)
            .field("hash", &format_args!("{:08x}", self.hash))
            .finish_non_exhaustive()
    }
}

impl Cosigner {
    /// Generates a fresh key pair using the operating system's CSPRNG.
    pub fn generate(name: &str) -> Result<Cosigner> {
        Cosigner::from_seed(name, &random_seed()?)
    }

    /// Builds a cosigner from a 32-byte Ed25519 seed.
    pub fn from_seed(name: &str, seed: &[u8; 32]) -> Result<Cosigner> {
        let kind = SignatureType::Ed25519Cosignature;
        check_key_name(name, kind)?;
        let key = SigningKey::from_bytes(seed);
        Ok(Cosigner {
            name: name.to_owned(),
            hash: ed25519_key_hash(name, kind, &key.verifying_key()),
            key,
        })
    }

    /// Parses a cosigner key of the form
    /// `PRIVATE+KEY+<name>+<hash>+<base64(0x04||seed)>`.
    pub fn from_skey(skey: &str) -> Result<Cosigner> {
        let (name, hash, seed) = parse_skey(skey, SignatureType::Ed25519Cosignature)?;
        let c = Cosigner::from_seed(name, &seed)?;
        if c.hash != hash {
            return Err(malformed("signer key hash does not match key"));
        }
        Ok(c)
    }

    /// Encodes the private key as `PRIVATE+KEY+<name>+<hash>+<base64>`.
    pub fn to_skey(&self) -> String {
        encode_skey(
            &self.name,
            self.hash,
            SignatureType::Ed25519Cosignature,
            &self.key,
        )
    }

    /// The matching verifier (type `0x04`).
    pub fn verifier(&self) -> Verifier {
        Verifier {
            name: self.name.clone(),
            hash: self.hash,
            kind: SignatureType::Ed25519Cosignature,
            key: self.key.verifying_key(),
        }
    }

    /// The cosigner name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The 32-bit key hash.
    pub fn key_hash(&self) -> u32 {
        self.hash
    }

    /// Returns the signature line of a cosignature over the note `text`
    /// (a checkpoint body) made at `timestamp`.
    pub(crate) fn cosign_text(&self, text: &str, timestamp: u64) -> Result<String> {
        if !text.ends_with('\n') {
            return Err(malformed("text must end with a newline"));
        }
        check_chars(text)?;
        if timestamp > MAX_TIMESTAMP {
            return Err(malformed("cosignature timestamp is above 2^63 - 1"));
        }
        let sig = self.key.sign(&cosigned_message(timestamp, text));
        let mut blob = Vec::with_capacity(4 + 8 + 64);
        blob.extend_from_slice(&self.hash.to_be_bytes());
        blob.extend_from_slice(&timestamp.to_be_bytes());
        blob.extend_from_slice(&sig.to_bytes());
        let mut line = String::with_capacity(self.name.len() + 108);
        push_signature_line(&mut line, &self.name, &blob);
        Ok(line)
    }
}

/// A signature line of a note.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NoteSignature {
    /// Key name.
    pub name: String,
    /// Key hash from the first four bytes of the signature blob.
    pub hash: u32,
    /// The base64 blob exactly as it appeared.
    pub base64: String,
    /// For a verified cosignature (signature type `0x04`): when the cosigner
    /// signed, in seconds since the Unix epoch. `None` for other
    /// signatures, including all unverified ones.
    pub timestamp: Option<u64>,
}

/// A note whose signatures have been checked by [`open`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Note {
    /// The signed text, including its final newline.
    pub text: String,
    /// Signatures that verified against a known key.
    pub verified: Vec<NoteSignature>,
    /// Signatures from keys that were not supplied.
    pub unverified: Vec<NoteSignature>,
}

/// Signs `text` (which must end in `\n`) with each signer and returns the
/// complete note.
pub fn sign(text: &str, signers: &[&Signer]) -> Result<String> {
    if !text.ends_with('\n') {
        return Err(malformed("text must end with a newline"));
    }
    check_chars(text)?;
    let mut out = String::with_capacity(text.len() + 1 + signers.len() * 120);
    out.push_str(text);
    out.push('\n');
    for s in signers {
        let sig = s.key.sign(text.as_bytes());
        let mut blob = Vec::with_capacity(68);
        blob.extend_from_slice(&s.hash.to_be_bytes());
        blob.extend_from_slice(&sig.to_bytes());
        push_signature_line(&mut out, &s.name, &blob);
    }
    Ok(out)
}

/// Notes may contain no ASCII control characters other than newline.
fn check_chars(s: &str) -> Result<()> {
    if s.chars().any(|c| c < ' ' && c != '\n') {
        return Err(malformed("control character in note"));
    }
    Ok(())
}

/// Parses a signed note and verifies its signatures against `known`.
///
/// Succeeds only if at least one signature verifies. A signature that
/// claims to come from a known key (same name and key hash) but does not
/// verify is an error. Signatures from unknown keys are collected in
/// [`Note::unverified`].
///
/// Cosignature keys (type `0x04`) verify `cosignature/v1` signatures over
/// the note text. C2SP defines those only for checkpoints, so open
/// cosigned notes with [`crate::checkpoint::open_checkpoint`], which also
/// parses the text, or with [`crate::policy::Policy::open_checkpoint`] to
/// require a quorum of witnesses.
pub fn open(msg: &[u8], known: &[Verifier]) -> Result<Note> {
    let msg = std::str::from_utf8(msg).map_err(|_| malformed("not UTF-8"))?;
    check_chars(msg)?;
    // The signature block starts after the last blank line.
    let split = msg
        .rfind("\n\n")
        .ok_or_else(|| malformed("missing signature block"))?;
    let (text, sigs) = (&msg[..split + 1], &msg[split + 2..]);
    if sigs.is_empty() || !sigs.ends_with('\n') {
        return Err(malformed("signature block must end with a newline"));
    }
    let mut note = Note {
        text: text.to_owned(),
        verified: Vec::new(),
        unverified: Vec::new(),
    };
    for (n, line) in sigs[..sigs.len() - 1].split('\n').enumerate() {
        if n >= MAX_SIGNATURES {
            return Err(malformed("too many signatures"));
        }
        let line = line
            .strip_prefix(SIG_PREFIX)
            .ok_or_else(|| malformed("signature line must start with an em dash"))?;
        let (name, b64) = line.split_once(' ').unwrap_or((line, ""));
        if !is_valid_key_name(name) || b64.is_empty() {
            return Err(malformed("bad signature line"));
        }
        let blob = STANDARD
            .decode(b64)
            .map_err(|_| malformed("bad signature base64"))?;
        if blob.len() < 5 {
            return Err(malformed("signature too short"));
        }
        let hash = u32::from_be_bytes([blob[0], blob[1], blob[2], blob[3]]);
        let line = NoteSignature {
            name: name.to_owned(),
            hash,
            base64: b64.to_owned(),
            timestamp: None,
        };
        match known.iter().find(|v| v.name == name && v.hash == hash) {
            None => {
                if !note.unverified.contains(&line) {
                    note.unverified.push(line);
                }
            }
            Some(v) => {
                if note
                    .verified
                    .iter()
                    .any(|s| s.name == name && s.hash == hash)
                {
                    continue; // only the first signature per key counts
                }
                let sig = &blob[4..];
                if !v.verify(text, sig) {
                    return Err(Error::Verification(format!(
                        "invalid signature for key {name}+{hash:08x}"
                    )));
                }
                note.verified.push(NoteSignature {
                    timestamp: v.timestamp(sig),
                    ..line
                });
            }
        }
    }
    if note.verified.is_empty() {
        return Err(Error::Verification(
            "note has no signature from a known key".into(),
        ));
    }
    Ok(note)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Test vectors from golang.org/x/mod/sumdb/note/note_test.go
    // (TestNewVerifier, TestNewSigner, TestSign), BSD-3-Clause.
    const PETER_VKEY: &str = "PeterNeumann+c74f20a3+ARpc2QcUPDhMQegwxbzhKqiBfsVkmqq/LDE4izWy10TW";
    const PETER_SKEY: &str =
        "PRIVATE+KEY+PeterNeumann+c74f20a3+AYEKFALVFGyNhPJEMzD1QIDr+Y7hfZx09iUvxdXHKDFz";
    const PETER_TEXT: &str = "If you think cryptography is the answer to your problem,\n\
                              then you don't know what your problem is.\n";
    const PETER_NOTE: &str = "If you think cryptography is the answer to your problem,\n\
        then you don't know what your problem is.\n\
        \n\
        \u{2014} PeterNeumann x08go/ZJkuBS9UG/SffcvIAQxVBtiFupLLr8pAcElZInNIuGUgYN1FFYC2pZSNXgKvqfqdngotpRZb6KE6RyyBwJnAM=\n";

    #[test]
    fn go_vectors_keys() {
        let v = Verifier::from_vkey(PETER_VKEY).unwrap();
        assert_eq!(v.name(), "PeterNeumann");
        assert_eq!(v.key_hash(), 0xc74f20a3);
        assert_eq!(v.to_vkey(), PETER_VKEY);
        let s = Signer::from_skey(PETER_SKEY).unwrap();
        assert_eq!(s.verifier(), v);
        assert_eq!(s.to_skey(), PETER_SKEY);
    }

    #[test]
    fn go_vectors_bad_keys() {
        // From TestNewVerifier: wrong-length key / unknown algorithm, both
        // with adjusted key hashes.
        assert!(
            Verifier::from_vkey(
                "PeterNeumann+cc469956+ARpc2QcUPDhMQegwxbzhKqiBfsVkmqq/LDE4izWy10TWBADKEY=="
            )
            .is_err()
        );
        assert!(
            Verifier::from_vkey(
                "PeterNeumann+173116ae+ZRpc2QcUPDhMQegwxbzhKqiBfsVkmqq/LDE4izWy10TW"
            )
            .is_err()
        );
        // Wrong hash.
        assert!(
            Verifier::from_vkey(
                "PeterNeumann+c74f20a4+ARpc2QcUPDhMQegwxbzhKqiBfsVkmqq/LDE4izWy10TW"
            )
            .is_err()
        );
        assert!(
            Verifier::from_vkey(
                "Peter Neumann+c74f20a3+ARpc2QcUPDhMQegwxbzhKqiBfsVkmqq/LDE4izWy10TW"
            )
            .is_err()
        );
        assert!(Signer::from_skey(&PETER_SKEY.replace("c74f20a3", "c74f20a4")).is_err());
        assert!(Signer::from_skey(PETER_VKEY).is_err());
    }

    #[test]
    fn go_vector_sign_is_byte_identical() {
        let s = Signer::from_skey(PETER_SKEY).unwrap();
        assert_eq!(sign(PETER_TEXT, &[&s]).unwrap(), PETER_NOTE);
    }

    #[test]
    fn go_vector_open() {
        let v = Verifier::from_vkey(PETER_VKEY).unwrap();
        let n = open(PETER_NOTE.as_bytes(), &[v]).unwrap();
        assert_eq!(n.text, PETER_TEXT);
        assert_eq!(n.verified.len(), 1);
        assert!(n.unverified.is_empty());
        // Without the key, the note does not open.
        assert!(open(PETER_NOTE.as_bytes(), &[]).is_err());
    }

    #[test]
    fn tampered_note_fails() {
        let v = Verifier::from_vkey(PETER_VKEY).unwrap();
        let bad = PETER_NOTE.replace("cryptography", "cryptoqraphy");
        assert!(matches!(
            open(bad.as_bytes(), std::slice::from_ref(&v)),
            Err(Error::Verification(_))
        ));
        let bad = PETER_NOTE.replace("x08go", "x08gp");
        assert!(open(bad.as_bytes(), std::slice::from_ref(&v)).is_err());
        // Control characters are rejected outright.
        let bad = PETER_NOTE.replace("then", "\tthen");
        assert!(matches!(
            open(bad.as_bytes(), &[v]),
            Err(Error::Malformed(_))
        ));
    }

    #[test]
    fn unknown_signatures_are_reported() {
        let a = Signer::from_seed("a.example", &[1; 32]).unwrap();
        let b = Signer::from_seed("b.example", &[2; 32]).unwrap();
        let note = sign("hello\n", &[&a, &b]).unwrap();
        let n = open(note.as_bytes(), &[a.verifier()]).unwrap();
        assert_eq!(n.verified.len(), 1);
        assert_eq!(n.unverified.len(), 1);
        assert_eq!(n.unverified[0].name, "b.example");
    }

    #[test]
    fn sign_requires_trailing_newline() {
        let a = Signer::from_seed("a", &[1; 32]).unwrap();
        assert!(sign("no newline", &[&a]).is_err());
    }

    // Cosignature vectors. C2SP and the Go implementations publish no
    // cosignature with its public key, so these were computed outside this
    // crate with Python's `cryptography` package (Ed25519 signatures are
    // deterministic): cosigner "witness.example/w1" with seed [4; 32],
    // over the example checkpoint and timestamp from C2SP tlog-cosignature.
    const W1_VKEY: &str =
        "witness.example/w1+141f260a+BMqTrBcFGHBx1nuDx/8O/oEI6OxFMFdddyaHkzPb2r58";
    const SOFA: &str =
        "example.com/behind-the-sofa\n20852163\nCsUYapGGPo4dkMgIAUqom/Xajj7h2fB2MPA3j2jxq2I=\n";
    const W1_COSIG: &str = "\u{2014} witness.example/w1 FB8mCgAAAABkGFDL82BuVAliPYXLWoJdqTHPN+gVatFS5l4TLdVUdui5SWFBYaPFa5qCTXt9oXy6f2KKtotpN9mICDJhWyA+srs/Ag==\n";
    /// Over `SOFA` plus the extension line "extension line".
    const W1_COSIG_EXT: &str = "\u{2014} witness.example/w1 FB8mCgAAAABkGFDLthBCEBgCjm2I3Sy4Tqhk0UY6aBWWjiMc06x/fanFQMn6mtxWtlYBSsdOyXCeeb3tdtLBIToMPyVB6v4stSTMDw==\n";
    /// Timestamps 0, 2^63 - 1 and (invalid) 2^63.
    const W1_COSIG_T0: &str = "\u{2014} witness.example/w1 FB8mCgAAAAAAAAAAqQMbMS5Xuyx6hJiCbq7ea0NTGv2pHXcSRE9aSz/B2UUt8t3VrfSMJWagj0WNMvfPhF8KgeZdTVshZa6Ml4gbAg==\n";
    const W1_COSIG_TMAX: &str = "\u{2014} witness.example/w1 FB8mCn//////////H0UelzaKUhvKngvu2dW6eaK6+AC6pM/l9KvTPGwRBRwKUdBe0z93JB5jmx+kXMwub7HR2Defm1yaUePU5mWDCA==\n";
    const W1_COSIG_T2_63: &str = "\u{2014} witness.example/w1 FB8mCoAAAAAAAAAAs3oK1yhj2tEtf/OVv9IAZYpn9HAdnER4cI++gwtDhAGIvO42BAm+kIWpAyyZ2fmFJ/t7agssN1i8vM69N+r7DQ==\n";
    /// The same name and key as an Ed25519 (type 0x01) key, and its
    /// signature over `SOFA`.
    const W1_ED25519_VKEY: &str =
        "witness.example/w1+34c406a6+AcqTrBcFGHBx1nuDx/8O/oEI6OxFMFdddyaHkzPb2r58";
    const W1_ED25519_SIG: &str = "\u{2014} witness.example/w1 NMQGpuogiaiylsMVuy+jZM4hh7tsCBFokubQ1fkKBmdr14oR1lfuw+EEkg7/K2JyqHBj8j2oMO2y+GhTC2JA4pOs4gA=\n";

    fn signed(text: &str, sig_lines: &[&str]) -> String {
        format!("{text}\n{}", sig_lines.concat())
    }

    fn sig_blob(line: &str) -> Vec<u8> {
        STANDARD
            .decode(line.trim_end().rsplit(' ').next().unwrap())
            .unwrap()
    }

    fn sig_line(name: &str, blob: &[u8]) -> String {
        format!("\u{2014} {name} {}\n", STANDARD.encode(blob))
    }

    #[test]
    fn cosignature_vkeys() {
        let v = Verifier::from_vkey(W1_VKEY).unwrap();
        assert_eq!(v.signature_type(), SignatureType::Ed25519Cosignature);
        assert_eq!(v.name(), "witness.example/w1");
        assert_eq!(v.key_hash(), 0x141f260a);
        assert_eq!(v.to_vkey(), W1_VKEY);
        assert_eq!(
            Verifier::new_cosignature(v.name(), *v.public_key()).unwrap(),
            v
        );
        // The same key as an Ed25519 key has another key hash.
        let e = Verifier::from_vkey(W1_ED25519_VKEY).unwrap();
        assert_eq!(e.signature_type(), SignatureType::Ed25519);
        assert_eq!(e.public_key(), v.public_key());
        assert_eq!(e.key_hash(), 0x34c406a6);
        // A real witness key (from transparency-dev/formats' tests).
        let r = Verifier::from_vkey(
            "remora.n621.de+da77ade7+BOvN63jn/bLvkieywe8R6UYAtVtNbZpXh34x7onlmtw2",
        )
        .unwrap();
        assert_eq!(r.signature_type(), SignatureType::Ed25519Cosignature);
        // Wrong hash for the type byte: W1's key with the 0x01 key hash.
        assert!(Verifier::from_vkey(&W1_VKEY.replace("141f260a", "34c406a6")).is_err());
    }

    #[test]
    fn cosigner_names_are_at_most_255_bytes() {
        let key = *Verifier::from_vkey(W1_VKEY).unwrap().public_key();
        assert!(Verifier::new_cosignature(&"a".repeat(255), key).is_ok());
        assert!(Verifier::new_cosignature(&"a".repeat(256), key).is_err());
        // Ed25519 note keys have no length limit.
        assert!(Verifier::new(&"a".repeat(256), key).is_ok());
    }

    #[test]
    fn cosigned_message_format() {
        // The example signed message in C2SP tlog-cosignature.
        assert_eq!(
            cosigned_message(1679315147, SOFA),
            b"cosignature/v1\ntime 1679315147\nexample.com/behind-the-sofa\n\
              20852163\nCsUYapGGPo4dkMgIAUqom/Xajj7h2fB2MPA3j2jxq2I=\n"
        );
        // sigsum-go, pkg/checkpoint TestToCosignedData.
        let body = "sigsum.org/v1/tree/66687aadf862bd776c8fc18b8e9f8e20089714856ee233b3902a591d0d5f2925\n\
                    257\nAAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\n";
        assert_eq!(
            cosigned_message(72623859790382856, body),
            format!("cosignature/v1\ntime 72623859790382856\n{body}").as_bytes()
        );
    }

    #[test]
    fn cosignature_known_answers() {
        let v = Verifier::from_vkey(W1_VKEY).unwrap();
        let vs = std::slice::from_ref(&v);
        let n = open(signed(SOFA, &[W1_COSIG]).as_bytes(), vs).unwrap();
        assert_eq!(n.text, SOFA);
        assert_eq!(n.verified.len(), 1);
        assert_eq!(n.verified[0].timestamp, Some(1679315147));
        // Extension lines are signed too.
        let ext = format!("{SOFA}extension line\n");
        let n = open(signed(&ext, &[W1_COSIG_EXT]).as_bytes(), vs).unwrap();
        assert_eq!(n.verified[0].timestamp, Some(1679315147));
        for (line, ts) in [(W1_COSIG_T0, 0), (W1_COSIG_TMAX, (1 << 63) - 1)] {
            let n = open(signed(SOFA, &[line]).as_bytes(), vs).unwrap();
            assert_eq!(n.verified[0].timestamp, Some(ts));
        }
    }

    #[test]
    fn bad_cosignatures_are_rejected() {
        let v = Verifier::from_vkey(W1_VKEY).unwrap();
        let vs = std::slice::from_ref(&v);
        let rejected =
            |note: String| matches!(open(note.as_bytes(), vs), Err(Error::Verification(_)));
        assert!(rejected(
            signed(SOFA, &[W1_COSIG]).replace("20852163", "20852164")
        ));
        // Adding or removing an extension line.
        assert!(rejected(signed(
            &format!("{SOFA}extension line\n"),
            &[W1_COSIG]
        )));
        assert!(rejected(signed(SOFA, &[W1_COSIG_EXT])));
        // A changed timestamp, and wrong lengths.
        let blob = sig_blob(W1_COSIG);
        let mut later = blob.clone();
        later[11] ^= 1;
        let mut long = blob.clone();
        long.push(0);
        for b in [&later[..], &blob[..blob.len() - 1], &long] {
            assert!(rejected(signed(SOFA, &[&sig_line(v.name(), b)])));
        }
        // A good signature with a timestamp beyond 2^63 - 1.
        assert!(rejected(signed(SOFA, &[W1_COSIG_T2_63])));
    }

    #[test]
    fn signature_types_do_not_mix() {
        let cosig = Verifier::from_vkey(W1_VKEY).unwrap();
        let ed = Verifier::from_vkey(W1_ED25519_VKEY).unwrap();
        // Same name and key, different key hashes: each verifier sees only
        // its own signature and ignores the other.
        let both = signed(SOFA, &[W1_ED25519_SIG, W1_COSIG]);
        let n = open(both.as_bytes(), std::slice::from_ref(&cosig)).unwrap();
        assert_eq!((n.verified.len(), n.unverified.len()), (1, 1));
        assert_eq!(n.verified[0].timestamp, Some(1679315147));
        assert_eq!(n.unverified[0].hash, ed.key_hash());
        assert_eq!(n.unverified[0].timestamp, None);
        let n = open(both.as_bytes(), std::slice::from_ref(&ed)).unwrap();
        assert_eq!(n.verified[0].timestamp, None);
        let only_ed = signed(SOFA, &[W1_ED25519_SIG]);
        assert!(open(only_ed.as_bytes(), std::slice::from_ref(&cosig)).is_err());
        let only_cosig = signed(SOFA, &[W1_COSIG]);
        assert!(open(only_cosig.as_bytes(), std::slice::from_ref(&ed)).is_err());
        // Relabelling one type of signature as the other fails to verify.
        let mut blob = sig_blob(W1_COSIG);
        blob[..4].copy_from_slice(&ed.key_hash().to_be_bytes());
        let relabelled = signed(SOFA, &[&sig_line(ed.name(), &blob)]);
        assert!(matches!(
            open(relabelled.as_bytes(), &[ed]),
            Err(Error::Verification(_))
        ));
        let mut blob = sig_blob(W1_ED25519_SIG);
        blob[..4].copy_from_slice(&cosig.key_hash().to_be_bytes());
        let relabelled = signed(SOFA, &[&sig_line(cosig.name(), &blob)]);
        assert!(matches!(
            open(relabelled.as_bytes(), &[cosig]),
            Err(Error::Verification(_))
        ));
    }

    const W1_SKEY: &str =
        "PRIVATE+KEY+witness.example/w1+141f260a+BAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE";

    #[test]
    fn cosigner_reproduces_known_answers() {
        let c = Cosigner::from_seed("witness.example/w1", &[4; 32]).unwrap();
        assert_eq!(c.verifier().to_vkey(), W1_VKEY);
        assert_eq!(c.to_skey(), W1_SKEY);
        assert_eq!(
            Cosigner::from_skey(W1_SKEY).unwrap().verifier(),
            c.verifier()
        );
        let ext = format!("{SOFA}extension line\n");
        for (text, ts, want) in [
            (SOFA, 1679315147, W1_COSIG),
            (&ext, 1679315147, W1_COSIG_EXT),
            (SOFA, 0, W1_COSIG_T0),
            (SOFA, (1 << 63) - 1, W1_COSIG_TMAX),
        ] {
            assert_eq!(c.cosign_text(text, ts).unwrap(), want);
        }
        assert!(c.cosign_text(SOFA, 1 << 63).is_err());
        assert!(c.cosign_text("no newline", 1).is_err());
        assert!(c.cosign_text("tab\there\n", 1).is_err());
    }

    #[test]
    fn cosigner_and_signer_keys_differ() {
        let c = Cosigner::from_seed("w", &[4; 32]).unwrap();
        let s = Signer::from_seed("w", &[4; 32]).unwrap();
        assert_ne!(c.key_hash(), s.key_hash());
        assert!(Signer::from_skey(&c.to_skey()).is_err());
        assert!(Cosigner::from_skey(&s.to_skey()).is_err());
        assert!(Cosigner::from_skey(&W1_SKEY.replace("141f260a", "141f260b")).is_err());
        assert!(Cosigner::from_seed(&"a".repeat(256), &[4; 32]).is_err());
        // A generated key works and its Debug output hides the private key.
        let g = Cosigner::generate("witness.example/w2").unwrap();
        let line = g.cosign_text(SOFA, 1).unwrap();
        let n = open(signed(SOFA, &[&line]).as_bytes(), &[g.verifier()]).unwrap();
        assert_eq!(n.verified[0].timestamp, Some(1));
        let skey = g.to_skey();
        // PRIVATE+KEY+<name>+<hash>+<key>, and base64 can contain a `+` too.
        let secret = skey.splitn(5, '+').nth(4).unwrap();
        assert!(!format!("{g:?}").contains(secret));
    }
}
