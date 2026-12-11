//! Known-answer tests against third-party reference vectors.
//!
//! * Leaf inputs, node hashes and root hashes are from
//!   `github.com/transparency-dev/merkle/testonly/constants.go`
//!   (Apache-2.0), which in turn come from the RFC 6962 reference
//!   implementation used by Certificate Transparency.
//! * The JSON probes under `tests/data/transparency-dev/` are copied from
//!   `github.com/transparency-dev/merkle/testdata` (see the README there).
//!   Every probe is fed to our verifier, and for every "happy path" probe
//!   whose tree is built from the reference leaves, our *generated* proof
//!   must be byte-for-byte identical to the reference proof.

use std::fs;
use std::path::Path;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde::Deserialize;
use tlog_rs::hash::{Hash, leaf_hash};
use tlog_rs::proof::{verify_consistency, verify_inclusion};
use tlog_rs::storage::MemoryStorage;
use tlog_rs::{Log, tree};

fn hd(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn h(s: &str) -> Hash {
    Hash::from_hex(s).unwrap()
}

/// `testonly.LeafInputs()`.
fn leaf_inputs() -> Vec<Vec<u8>> {
    [
        "",
        "00",
        "10",
        "2021",
        "3031",
        "40414243",
        "5051525354555657",
        "606162636465666768696a6b6c6d6e6f",
    ]
    .iter()
    .map(|s| hd(s))
    .collect()
}

/// `testonly.RootHashes()`, indexed by tree size.
const ROOTS: [&str; 9] = [
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
    "fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125",
    "aeb6bcfe274b70a14fb067a5e5578264db0fa9b51af5e0ba159158f329e06e77",
    "d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7",
    "4e3bbb1f7b478dcfe71fb631631519a3bca12c9aefca1612bfce4c13a86264d4",
    "76e67dadbcdf1e10e1b74ddc608abd2f98dfb16fbce75277b5232a127f2087ef",
    "ddb89be403809e325750d3d263cd78929c2942b7942a34b77e122c9594a74c8c",
    "5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328",
];

/// `testonly.NodeHashes()`: complete subtree hashes, by level.
const NODES: [&[&str]; 4] = [
    &[
        "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
        "96a296d224f285c67bee93c30f8a309157f0daa35dc5b87e410b78630a09cfc7",
        "0298d122906dcfc10892cb53a73992fc5b9f493ea4c9badb27b791b4127a7fe7",
        "07506a85fd9dd2f120eb694f86011e5bb4662e5c415a62917033d4a9624487e7",
        "bc1a0643b12e4d2d7c77918f44e0f4f79a838b6cf9ec5b5c283e1f4d88599e6b",
        "4271a26be0d8a84f0bd54c8c302e7cb3a3b5d1fa6780a40bcce2873477dab658",
        "b08693ec2e721597130641e8211e7eedccb4c26413963eee6c1e2ed16ffb1a5f",
        "46f6ffadd3d06a09ff3c5860d2755c8b9819db7df44251788c7d8e3180de8eb1",
    ],
    &[
        "fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125",
        "5f083f0a1a33ca076a95279832580db3e0ef4584bdff1f54c8a360f50de3031e",
        "0ebc5d3437fbe2db158b9f126a1d118e308181031d0a949f8dededebc558ef6a",
        "ca854ea128ed050b41b35ffc1b87b8eb2bde461e9e3b5596ece6b9d5975a0ae0",
    ],
    &[
        "d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7",
        "6b47aaf29ee3c2af9af889bc1fb9254dabd31177f16232dd6aab035ca39bf6e4",
    ],
    &["5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328"],
];

fn reference_log() -> Log<MemoryStorage> {
    let mut log = Log::new(MemoryStorage::new());
    for e in leaf_inputs() {
        log.append(&e).unwrap();
    }
    log
}

#[test]
fn root_hashes_match_reference() {
    let log = reference_log();
    for (size, want) in ROOTS.iter().enumerate() {
        assert_eq!(log.root_at(size as u64).unwrap(), h(want), "size {size}");
    }
}

#[test]
fn node_hashes_match_reference() {
    let log = reference_log();
    for (level, nodes) in NODES.iter().enumerate() {
        for (i, want) in nodes.iter().enumerate() {
            let idx = tree::stored_hash_index(level as u32, i as u64);
            let got = tree::HashReader::stored_hash(log.storage(), idx).unwrap();
            assert_eq!(got, h(want), "level {level} index {i}");
        }
    }
    for (i, e) in leaf_inputs().iter().enumerate() {
        assert_eq!(leaf_hash(e), h(NODES[0][i]));
    }
}

// --- JSON probes -------------------------------------------------------

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct InclusionProbe {
    leaf_idx: u64,
    tree_size: u64,
    root: Option<String>,
    leaf_hash: Option<String>,
    proof: Option<Vec<String>>,
    desc: String,
    want_err: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ConsistencyProbe {
    size1: u64,
    size2: u64,
    root1: Option<String>,
    root2: Option<String>,
    proof: Option<Vec<String>>,
    desc: String,
    want_err: bool,
}

/// Go's encoding/json encodes []byte as standard base64 and nil as null.
/// Values that are not exactly 32 bytes cannot be represented as a `Hash`;
/// the reference verifier rejects them too, so they map to `None`.
fn b64_hash(s: &Option<String>) -> Option<Hash> {
    let v = STANDARD.decode(s.as_deref().unwrap_or("")).ok()?;
    Hash::from_slice(&v)
}

fn b64_proof(p: &Option<Vec<String>>) -> Option<Vec<Hash>> {
    p.as_deref()
        .unwrap_or(&[])
        .iter()
        .map(|s| b64_hash(&Some(s.clone())))
        .collect()
}

fn probes<T: for<'de> Deserialize<'de>>(dir: &str) -> Vec<(String, T)> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/data/transparency-dev")
        .join(dir);
    let mut out = Vec::new();
    let mut stack = vec![root];
    while let Some(d) = stack.pop() {
        for e in fs::read_dir(&d).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                stack.push(p);
            } else if p.extension().is_some_and(|x| x == "json") {
                let v = serde_json::from_slice(&fs::read(&p).unwrap()).unwrap();
                out.push((p.display().to_string(), v));
            }
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

#[test]
fn inclusion_probes() {
    let all: Vec<(String, InclusionProbe)> = probes("inclusion");
    assert!(all.len() > 50, "only {} inclusion probes found", all.len());
    let mut failures = Vec::new();
    for (path, p) in &all {
        let res = match (
            b64_hash(&p.leaf_hash),
            b64_hash(&p.root),
            b64_proof(&p.proof),
        ) {
            (Some(leaf), Some(root), Some(proof)) => {
                verify_inclusion(p.leaf_idx, p.tree_size, &leaf, &proof, &root)
            }
            _ => Err(tlog_rs::Error::Malformed("not a 32-byte hash".into())),
        };
        if res.is_err() != p.want_err {
            failures.push(format!("{path} ({}): got {res:?}", p.desc));
        }
    }
    assert!(
        failures.is_empty(),
        "{} / {} failed:\n{}",
        failures.len(),
        all.len(),
        failures.join("\n")
    );
}

#[test]
fn consistency_probes() {
    let all: Vec<(String, ConsistencyProbe)> = probes("consistency");
    assert!(
        all.len() > 50,
        "only {} consistency probes found",
        all.len()
    );
    let mut failures = Vec::new();
    let mut unrepresentable = Vec::new();
    for (path, p) in &all {
        let res = match (b64_hash(&p.root1), b64_hash(&p.root2), b64_proof(&p.proof)) {
            (Some(r1), Some(r2), Some(proof)) => {
                verify_consistency(p.size1, p.size2, &r1, &r2, &proof)
            }
            _ if !p.want_err => {
                // The Go API takes roots as []byte and, when size1 == size2,
                // only compares them for equality, so it accepts non-32-byte
                // "roots". Our API takes `Hash` (exactly 32 bytes) and cannot
                // express this input at all.
                unrepresentable.push(p.desc.clone());
                continue;
            }
            _ => Err(tlog_rs::Error::Malformed("not a 32-byte hash".into())),
        };
        if res.is_err() != p.want_err {
            failures.push(format!("{path} ({}): got {res:?}", p.desc));
        }
    }
    assert!(
        failures.is_empty(),
        "{} / {} failed:\n{}",
        failures.len(),
        all.len(),
        failures.join("\n")
    );
    assert_eq!(
        unrepresentable,
        ["sizes are equal (one) and proof is empty"]
    );
}

#[test]
fn generated_proofs_match_reference_happy_paths() {
    let log = reference_log();
    let mut checked = 0;
    for (path, p) in probes::<InclusionProbe>("inclusion") {
        if p.want_err || p.tree_size > 8 {
            continue;
        }
        if b64_hash(&p.root) != Some(log.root_at(p.tree_size).unwrap()) {
            continue; // probe built from different leaves
        }
        let got = log.inclusion_proof(p.leaf_idx, p.tree_size).unwrap();
        assert_eq!(Some(got.hashes), b64_proof(&p.proof), "{path}");
        checked += 1;
    }
    for (path, p) in probes::<ConsistencyProbe>("consistency") {
        if p.want_err || p.size2 > 8 || p.size1 == 0 {
            continue;
        }
        if b64_hash(&p.root2) != Some(log.root_at(p.size2).unwrap()) {
            continue;
        }
        let got = log.consistency_proof(p.size1, p.size2).unwrap();
        assert_eq!(Some(got.hashes), b64_proof(&p.proof), "{path}");
        checked += 1;
    }
    assert!(
        checked >= 8,
        "only {checked} happy-path probes were comparable"
    );
    eprintln!("compared {checked} generated proofs with reference proofs");
}
