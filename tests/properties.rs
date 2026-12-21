//! Property tests: generated proofs equal an independent, naive
//! transcription of the RFC 6962 definitions, always verify, and stop
//! verifying under tampering; so do witness-cosigned checkpoints.

use proptest::prelude::*;
use tlog_rs::Log;
use tlog_rs::checkpoint::Checkpoint;
use tlog_rs::hash::{Hash, leaf_hash, node_hash};
use tlog_rs::note::{Cosigner, Signer};
use tlog_rs::policy::{Policy, Quorum};
use tlog_rs::proof::{verify_consistency, verify_inclusion};
use tlog_rs::storage::{FileStorage, MemoryStorage};

// --- Naive reference: literal RFC 6962 section 2.1 recursion over slices.

fn k_of(n: usize) -> usize {
    let mut k = 1;
    while k << 1 < n {
        k <<= 1;
    }
    k
}

fn mth(d: &[Hash]) -> Hash {
    match d.len() {
        0 => Hash::EMPTY,
        1 => d[0],
        n => {
            let k = k_of(n);
            node_hash(&mth(&d[..k]), &mth(&d[k..]))
        }
    }
}

fn path(m: usize, d: &[Hash]) -> Vec<Hash> {
    let n = d.len();
    if n <= 1 {
        return vec![];
    }
    let k = k_of(n);
    if m < k {
        let mut p = path(m, &d[..k]);
        p.push(mth(&d[k..]));
        p
    } else {
        let mut p = path(m - k, &d[k..]);
        p.push(mth(&d[..k]));
        p
    }
}

fn subproof(m: usize, d: &[Hash], b: bool) -> Vec<Hash> {
    let n = d.len();
    if m == n {
        return if b { vec![] } else { vec![mth(d)] };
    }
    let k = k_of(n);
    if m <= k {
        let mut p = subproof(m, &d[..k], b);
        p.push(mth(&d[k..]));
        p
    } else {
        let mut p = subproof(m - k, &d[k..], false);
        p.push(mth(&d[..k]));
        p
    }
}

fn entries(n: usize) -> Vec<Vec<u8>> {
    (0..n).map(|i| format!("entry-{i}").into_bytes()).collect()
}

fn build(n: usize) -> (Log<MemoryStorage>, Vec<Hash>) {
    let mut log = Log::new(MemoryStorage::new());
    let es = entries(n);
    log.append_batch(&es).unwrap();
    let leaves = es.iter().map(|e| leaf_hash(e)).collect();
    (log, leaves)
}

fn flip(h: &mut Hash, bit: usize) {
    h.0[(bit / 8) % 32] ^= 1 << (bit % 8);
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn roots_match_naive(n in 0usize..300) {
        let (log, leaves) = build(n);
        for size in 0..=n {
            prop_assert_eq!(log.root_at(size as u64).unwrap(), mth(&leaves[..size]));
        }
    }

    #[test]
    fn inclusion_proofs_verify_and_resist_tampering(
        (n, idx) in (1usize..1500).prop_flat_map(|n| (Just(n), 0..n)),
        bit in 0usize..256,
        pick in any::<prop::sample::Index>(),
        other in any::<prop::sample::Index>(),
    ) {
        let (log, leaves) = build(n);
        let (i, size) = (idx as u64, n as u64);
        let root = log.root().unwrap();
        let p = log.inclusion_proof(i, size).unwrap();
        prop_assert_eq!(&p.hashes, &path(idx, &leaves));
        verify_inclusion(i, size, &leaves[idx], &p.hashes, &root).unwrap();

        // Text encoding round-trips.
        let parsed = tlog_rs::proof::InclusionProof::from_text(&p.to_text()).unwrap();
        prop_assert_eq!(&parsed, &p);

        if !p.hashes.is_empty() {
            // Flip one bit of one proof hash.
            let mut bad = p.hashes.clone();
            let j = pick.index(bad.len());
            flip(&mut bad[j], bit);
            prop_assert!(verify_inclusion(i, size, &leaves[idx], &bad, &root).is_err());
            // Drop the last hash.
            prop_assert!(verify_inclusion(i, size, &leaves[idx], &p.hashes[..p.hashes.len() - 1], &root).is_err());
        }
        // Extra hash.
        let mut longer = p.hashes.clone();
        longer.push(leaves[0]);
        prop_assert!(verify_inclusion(i, size, &leaves[idx], &longer, &root).is_err());
        // Wrong leaf.
        let mut wrong_leaf = leaves[idx];
        flip(&mut wrong_leaf, bit);
        prop_assert!(verify_inclusion(i, size, &wrong_leaf, &p.hashes, &root).is_err());
        // Claiming a different index for the same leaf and path.
        let j = other.index(n);
        if j != idx {
            prop_assert!(verify_inclusion(j as u64, size, &leaves[idx], &p.hashes, &root).is_err());
        }
        // Wrong root.
        let mut wrong_root = root;
        flip(&mut wrong_root, bit);
        prop_assert!(verify_inclusion(i, size, &leaves[idx], &p.hashes, &wrong_root).is_err());
    }

    #[test]
    fn consistency_proofs_verify_and_resist_tampering(
        (old, new) in (1usize..1500).prop_flat_map(|n| (1..=n, Just(n))),
        bit in 0usize..256,
        pick in any::<prop::sample::Index>(),
    ) {
        let (log, leaves) = build(new);
        let (m, n) = (old as u64, new as u64);
        let r1 = log.root_at(m).unwrap();
        let r2 = log.root_at(n).unwrap();
        let p = log.consistency_proof(m, n).unwrap();
        prop_assert_eq!(&p.hashes, &subproof(old, &leaves, true));
        verify_consistency(m, n, &r1, &r2, &p.hashes).unwrap();

        let parsed = tlog_rs::proof::ConsistencyProof::from_text(&p.to_text()).unwrap();
        prop_assert_eq!(&parsed, &p);

        if !p.hashes.is_empty() {
            let mut bad = p.hashes.clone();
            let j = pick.index(bad.len());
            flip(&mut bad[j], bit);
            prop_assert!(verify_consistency(m, n, &r1, &r2, &bad).is_err());
            prop_assert!(verify_consistency(m, n, &r1, &r2, &p.hashes[..p.hashes.len() - 1]).is_err());
        }
        let mut longer = p.hashes.clone();
        longer.push(r1);
        prop_assert!(verify_consistency(m, n, &r1, &r2, &longer).is_err());
        let (mut b1, mut b2) = (r1, r2);
        flip(&mut b1, bit);
        flip(&mut b2, bit);
        prop_assert!(verify_consistency(m, n, &b1, &r2, &p.hashes).is_err());
        prop_assert!(verify_consistency(m, n, &r1, &b2, &p.hashes).is_err());
        if m != n {
            // Swapping the trees must not verify.
            prop_assert!(verify_consistency(n, m, &r2, &r1, &p.hashes).is_err());
        }
    }

    /// A proof for a log that diverged (a different entry at some index
    /// below `old`) must not verify against the honest log's old root.
    #[test]
    fn forked_history_is_detected(
        (old, new) in (2usize..400).prop_flat_map(|n| (1..n, Just(n))),
        victim in any::<prop::sample::Index>(),
    ) {
        let honest = build(new).0;
        let mut es = entries(new);
        let v = victim.index(old);
        es[v] = b"rewritten history".to_vec();
        let mut forked = Log::new(MemoryStorage::new());
        forked.append_batch(&es).unwrap();
        let p = forked.consistency_proof(old as u64, new as u64).unwrap();
        let honest_old = honest.root_at(old as u64).unwrap();
        let forked_new = forked.root().unwrap();
        prop_assert!(verify_consistency(old as u64, new as u64, &honest_old, &forked_new, &p.hashes).is_err());
    }

    /// Appending one by one, in random batches, or all at once gives the
    /// same tree.
    #[test]
    fn batching_does_not_change_the_tree(n in 0usize..300, cuts in prop::collection::vec(any::<prop::sample::Index>(), 0..10)) {
        let es = entries(n);
        let mut one = Log::new(MemoryStorage::new());
        for e in &es {
            one.append(e).unwrap();
        }
        let mut cuts: Vec<usize> = cuts.iter().map(|c| c.index(n + 1)).collect();
        cuts.push(0);
        cuts.push(n);
        cuts.sort_unstable();
        let mut batched = Log::new(MemoryStorage::new());
        for w in cuts.windows(2) {
            batched.append_batch(&es[w[0]..w[1]]).unwrap();
        }
        prop_assert_eq!(one.root().unwrap(), batched.root().unwrap());
        prop_assert_eq!(one.root().unwrap(), build(n).0.root().unwrap());
        batched.verify_storage().unwrap();
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(24))]

    /// The file backend agrees with the in-memory backend, including after
    /// being closed and reopened.
    #[test]
    fn file_backend_matches_memory(sizes in prop::collection::vec(0usize..40, 1..6)) {
        let dir = tempfile::tempdir().unwrap();
        let mut mem = Log::new(MemoryStorage::new());
        let mut file = Log::new(FileStorage::create(dir.path().join("log")).unwrap());
        let mut counter = 0;
        for s in sizes {
            let batch: Vec<Vec<u8>> = (0..s).map(|_| { counter += 1; format!("e{counter}").into_bytes() }).collect();
            mem.append_batch(&batch).unwrap();
            file.append_batch(&batch).unwrap();
            // Reopen between batches.
            drop(file);
            file = Log::new(FileStorage::open(dir.path().join("log")).unwrap());
            prop_assert!(file.storage().recovery().is_clean());
            prop_assert_eq!(mem.root().unwrap(), file.root().unwrap());
        }
        let n = mem.size();
        for i in 0..n {
            prop_assert_eq!(mem.entry(i).unwrap(), file.entry(i).unwrap());
            prop_assert_eq!(mem.inclusion_proof(i, n).unwrap(), file.inclusion_proof(i, n).unwrap());
        }
        for m in 1..=n {
            prop_assert_eq!(mem.consistency_proof(m, n).unwrap(), file.consistency_proof(m, n).unwrap());
        }
        file.verify_storage().unwrap();
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    /// A checkpoint signed by the log and cosigned by the witness that the
    /// policy requires verifies, and changing any one byte of it does not.
    #[test]
    fn cosigned_checkpoints_resist_tampering(
        size in any::<u64>(),
        root in any::<[u8; 32]>(),
        extensions in prop::collection::vec("[a-z0-9]{1,12}", 0..3),
        timestamp in 0..=i64::MAX as u64,
        pos in any::<prop::sample::Index>(),
        delta in 1u8..=255,
    ) {
        let log = Signer::from_seed("example.com/log", &[1; 32]).unwrap();
        let witness = Cosigner::from_seed("witness.example/w", &[2; 32]).unwrap();
        let policy = Policy::new(vec![log.verifier()], Quorum::Witness(witness.verifier())).unwrap();
        let cp = Checkpoint {
            origin: "example.com/log".into(),
            size,
            root: Hash(root),
            extensions,
        };
        let note = cp.sign(&[&log]).unwrap() + &cp.cosign(&witness, timestamp).unwrap();
        let sc = policy.open_checkpoint(note.as_bytes(), None).unwrap();
        prop_assert_eq!(&sc.checkpoint, &cp);
        prop_assert_eq!(sc.note.verified[1].timestamp, Some(timestamp));

        let mut bad = note.into_bytes();
        let i = pos.index(bad.len());
        bad[i] ^= delta;
        prop_assert!(policy.open_checkpoint(&bad, None).is_err());
    }
}
