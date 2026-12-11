//! Ed25519 signed notes, as specified by C2SP `signed-note`
//! (<https://c2sp.org/signed-note>) and implemented by Go's
//! `golang.org/x/mod/sumdb/note`.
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
//! `SHA-256(name || "\n" || 0x01 || ed25519 public key)`.
//!
//! Only the Ed25519 algorithm (type byte `0x01`) is implemented. Signatures
//! from keys the caller does not know (including other algorithms) are
//! returned as unverified and otherwise ignored, as the spec requires.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use ed25519_dalek::{Signature as EdSignature, Signer as _, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};

use crate::error::{Error, Result};

const ALG_ED25519: u8 = 0x01;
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

fn ed25519_key_hash(name: &str, key: &VerifyingKey) -> u32 {
    let mut b = [0u8; 33];
    b[0] = ALG_ED25519;
    b[1..].copy_from_slice(key.as_bytes());
    key_hash(name, &b)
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

/// A note verifier: a key name and Ed25519 public key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Verifier {
    name: String,
    hash: u32,
    key: VerifyingKey,
}

impl Verifier {
    /// Parses a verifier key of the form `<name>+<hash>+<base64(0x01||pubkey)>`.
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
        if key[0] != ALG_ED25519 {
            return Err(malformed("unsupported verifier key algorithm"));
        }
        let pk: [u8; 32] = key[1..].try_into().map_err(|_| bad())?;
        let key = VerifyingKey::from_bytes(&pk).map_err(|_| bad())?;
        Ok(Verifier {
            name: name.to_owned(),
            hash,
            key,
        })
    }

    /// Builds a verifier from a name and raw public key.
    pub fn new(name: &str, key: VerifyingKey) -> Result<Verifier> {
        if !is_valid_key_name(name) {
            return Err(malformed("invalid key name"));
        }
        Ok(Verifier {
            name: name.to_owned(),
            hash: ed25519_key_hash(name, &key),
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

    /// Encodes the verifier key as `<name>+<hash>+<base64>`.
    pub fn to_vkey(&self) -> String {
        let mut b = vec![ALG_ED25519];
        b.extend_from_slice(self.key.as_bytes());
        format!("{}+{:08x}+{}", self.name, self.hash, STANDARD.encode(b))
    }

    fn verify(&self, msg: &[u8], sig: &[u8]) -> bool {
        let Ok(sig) = EdSignature::from_slice(sig) else {
            return false;
        };
        self.key.verify_strict(msg, &sig).is_ok()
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
        let mut seed = [0u8; 32];
        getrandom::fill(&mut seed)
            .map_err(|e| Error::Io(std::io::Error::other(format!("getrandom: {e}"))))?;
        Signer::from_seed(name, &seed)
    }

    /// Builds a signer from a 32-byte Ed25519 seed.
    pub fn from_seed(name: &str, seed: &[u8; 32]) -> Result<Signer> {
        if !is_valid_key_name(name) {
            return Err(malformed("invalid key name"));
        }
        let key = SigningKey::from_bytes(seed);
        Ok(Signer {
            name: name.to_owned(),
            hash: ed25519_key_hash(name, &key.verifying_key()),
            key,
        })
    }

    /// Parses a signer key of the form
    /// `PRIVATE+KEY+<name>+<hash>+<base64(0x01||seed)>`.
    pub fn from_skey(skey: &str) -> Result<Signer> {
        let bad = || malformed("invalid signer key");
        let rest = skey.strip_prefix("PRIVATE+KEY+").ok_or_else(bad)?;
        let (name, rest) = rest.split_once('+').ok_or_else(bad)?;
        let (hash, key) = parse_hash_and_key(rest).ok_or_else(bad)?;
        if key.first() != Some(&ALG_ED25519) {
            return Err(malformed("unsupported signer key algorithm"));
        }
        let seed: [u8; 32] = key[1..].try_into().map_err(|_| bad())?;
        let s = Signer::from_seed(name, &seed)?;
        if s.hash != hash {
            return Err(malformed("signer key hash does not match key"));
        }
        Ok(s)
    }

    /// Encodes the private key as `PRIVATE+KEY+<name>+<hash>+<base64>`.
    pub fn to_skey(&self) -> String {
        let mut b = vec![ALG_ED25519];
        b.extend_from_slice(self.key.as_bytes());
        format!(
            "PRIVATE+KEY+{}+{:08x}+{}",
            self.name,
            self.hash,
            STANDARD.encode(b)
        )
    }

    /// The matching verifier.
    pub fn verifier(&self) -> Verifier {
        Verifier {
            name: self.name.clone(),
            hash: self.hash,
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

/// A signature line of a note.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NoteSignature {
    /// Key name.
    pub name: String,
    /// Key hash from the first four bytes of the signature blob.
    pub hash: u32,
    /// The base64 blob exactly as it appeared.
    pub base64: String,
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
        out.push_str(SIG_PREFIX);
        out.push_str(&s.name);
        out.push(' ');
        out.push_str(&STANDARD.encode(blob));
        out.push('\n');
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
        let sig = NoteSignature {
            name: name.to_owned(),
            hash,
            base64: b64.to_owned(),
        };
        match known.iter().find(|v| v.name == name && v.hash == hash) {
            None => {
                if !note.unverified.contains(&sig) {
                    note.unverified.push(sig);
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
                if !v.verify(text.as_bytes(), &blob[4..]) {
                    return Err(Error::Verification(format!(
                        "invalid signature for key {name}+{hash:08x}"
                    )));
                }
                note.verified.push(sig);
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
}
