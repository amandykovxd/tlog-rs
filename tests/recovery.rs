//! Crash-recovery and corruption tests for the file backend.
//!
//! A crash during an append can leave any prefix of the not-yet-committed
//! bytes on disk (or bytes that were allocated but never written). These
//! tests construct those states directly and check that opening the log
//! returns to exactly the last committed state, and that damage to
//! committed data is reported instead of silently "repaired".

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;

use tlog_rs::storage::{FileStorage, MemoryStorage};
use tlog_rs::{Error, Log};

fn entries(range: std::ops::Range<usize>) -> Vec<Vec<u8>> {
    range
        .map(|i| format!("entry number {i}").into_bytes())
        .collect()
}

fn file_log(dir: &Path, n: usize) -> Log<FileStorage> {
    let mut log = Log::new(FileStorage::create(dir).unwrap());
    if n > 0 {
        log.append_batch(&entries(0..n)).unwrap();
    }
    log
}

fn reopen(dir: &Path) -> tlog_rs::Result<Log<FileStorage>> {
    FileStorage::open(dir).map(Log::new)
}

fn append_bytes(path: &Path, bytes: &[u8]) {
    let mut f = OpenOptions::new().append(true).open(path).unwrap();
    f.write_all(bytes).unwrap();
}

fn flip_byte(path: &Path, offset_from_end: u64) {
    let mut b = fs::read(path).unwrap();
    let i = b.len() - 1 - offset_from_end as usize;
    b[i] ^= 0x40;
    fs::write(path, b).unwrap();
}

#[test]
fn reopen_is_clean() {
    let d = tempfile::tempdir().unwrap();
    let root = file_log(d.path(), 10).root().unwrap();
    let log = reopen(d.path()).unwrap();
    assert!(log.storage().recovery().is_clean());
    assert_eq!(log.size(), 10);
    assert_eq!(log.root().unwrap(), root);
}

#[test]
fn second_open_is_locked_out() {
    let d = tempfile::tempdir().unwrap();
    let _log = file_log(d.path(), 1);
    assert!(matches!(reopen(d.path()), Err(Error::Locked(_))));
}

#[test]
fn create_refuses_existing_log() {
    let d = tempfile::tempdir().unwrap();
    drop(file_log(d.path(), 1));
    assert!(FileStorage::create(d.path()).is_err());
    // ...and did not damage it.
    assert_eq!(reopen(d.path()).unwrap().size(), 1);
}

/// Simulates a crash after steps 1 and 2 of the commit protocol (all data
/// written) but before HEAD was replaced, then every shorter torn prefix of
/// that uncommitted data.
#[test]
fn every_torn_prefix_of_an_uncommitted_append_is_discarded() {
    let template = tempfile::tempdir().unwrap();
    let committed = 5;
    drop(file_log(template.path(), committed));
    let head = fs::read(template.path().join("HEAD")).unwrap();
    let base_entries = fs::read(template.path().join("entries.dat")).unwrap();
    let base_hashes = fs::read(template.path().join("hashes.dat")).unwrap();
    let want_root = reopen(template.path()).unwrap().root().unwrap();

    // Perform the next append for real, then roll HEAD back.
    {
        let mut log = reopen(template.path()).unwrap();
        log.append_batch(&entries(committed..committed + 3))
            .unwrap();
    }
    let full_entries = fs::read(template.path().join("entries.dat")).unwrap();
    let full_hashes = fs::read(template.path().join("hashes.dat")).unwrap();
    assert!(full_entries.len() > base_entries.len());

    let mut cases = 0;
    for e_len in base_entries.len()..=full_entries.len() {
        // Torn hash file only matters once entries are complete (hashes are
        // written strictly after the entries are flushed), but trying all
        // combinations costs little and checks a stricter property.
        for h_len in [
            base_hashes.len(),
            (base_hashes.len() + full_hashes.len()) / 2,
            full_hashes.len(),
        ] {
            let d = tempfile::tempdir().unwrap();
            fs::write(d.path().join("HEAD"), &head).unwrap();
            fs::write(d.path().join("entries.dat"), &full_entries[..e_len]).unwrap();
            fs::write(d.path().join("hashes.dat"), &full_hashes[..h_len]).unwrap();
            let log = reopen(d.path()).unwrap();
            assert_eq!(log.size(), committed as u64);
            assert_eq!(log.root().unwrap(), want_root);
            let r = log.storage().recovery();
            assert_eq!(r.discarded_entry_bytes, (e_len - base_entries.len()) as u64);
            assert_eq!(r.discarded_hash_bytes, (h_len - base_hashes.len()) as u64);
            log.verify_storage().unwrap();
            // The log is writable again and ends up identical to a log that
            // never crashed.
            let mut log = log;
            log.append_batch(&entries(committed..committed + 3))
                .unwrap();
            assert_eq!(
                fs::read(d.path().join("entries.dat")).unwrap(),
                full_entries
            );
            assert_eq!(fs::read(d.path().join("hashes.dat")).unwrap(), full_hashes);
            cases += 1;
        }
    }
    assert!(cases > 100);
}

#[test]
fn zero_filled_tail_is_discarded() {
    // Some file systems can expose allocated-but-unwritten blocks as zeros
    // after a crash.
    let d = tempfile::tempdir().unwrap();
    drop(file_log(d.path(), 3));
    append_bytes(&d.path().join("entries.dat"), &[0u8; 4096]);
    append_bytes(&d.path().join("hashes.dat"), &[0u8; 4096]);
    let log = reopen(d.path()).unwrap();
    assert_eq!(log.size(), 3);
    assert_eq!(log.storage().recovery().discarded_entry_bytes, 4096);
    assert_eq!(log.storage().recovery().discarded_hash_bytes, 4096);
}

#[test]
fn stale_head_tmp_is_removed() {
    let d = tempfile::tempdir().unwrap();
    drop(file_log(d.path(), 2));
    fs::write(d.path().join("HEAD.tmp"), "tlog-rs head v1\n99\n").unwrap();
    let log = reopen(d.path()).unwrap();
    assert_eq!(log.size(), 2);
    assert!(log.storage().recovery().removed_stale_head);
    assert!(!d.path().join("HEAD.tmp").exists());
}

#[test]
fn committed_entry_corruption_is_an_error() {
    let d = tempfile::tempdir().unwrap();
    drop(file_log(d.path(), 4));
    flip_byte(&d.path().join("entries.dat"), 0); // last committed entry
    assert!(matches!(reopen(d.path()), Err(Error::Corrupt(_))));
}

#[test]
fn truncated_committed_entries_are_an_error() {
    let d = tempfile::tempdir().unwrap();
    drop(file_log(d.path(), 4));
    let p = d.path().join("entries.dat");
    let len = fs::metadata(&p).unwrap().len();
    OpenOptions::new()
        .write(true)
        .open(&p)
        .unwrap()
        .set_len(len - 1)
        .unwrap();
    assert!(matches!(reopen(d.path()), Err(Error::Corrupt(_))));
}

#[test]
fn truncated_committed_hashes_are_an_error() {
    let d = tempfile::tempdir().unwrap();
    drop(file_log(d.path(), 4));
    let p = d.path().join("hashes.dat");
    let len = fs::metadata(&p).unwrap().len();
    OpenOptions::new()
        .write(true)
        .open(&p)
        .unwrap()
        .set_len(len - 32)
        .unwrap();
    assert!(matches!(reopen(d.path()), Err(Error::Corrupt(_))));
}

#[test]
fn hash_on_root_path_corruption_is_detected_on_open() {
    let d = tempfile::tempdir().unwrap();
    drop(file_log(d.path(), 4));
    // With 4 leaves the last stored hash is the root of the full tree.
    flip_byte(&d.path().join("hashes.dat"), 0);
    assert!(matches!(reopen(d.path()), Err(Error::Corrupt(_))));
}

#[test]
fn interior_hash_corruption_is_detected_by_verify_storage() {
    let d = tempfile::tempdir().unwrap();
    drop(file_log(d.path(), 4));
    // Stored hash 0 is leaf 0's hash. Opening only recomputes the root from
    // the complete-subtree hashes it needs (here: just the level-2 node), so
    // this damage is invisible until a full check...
    let p = d.path().join("hashes.dat");
    let mut b = fs::read(&p).unwrap();
    b[8] ^= 1;
    fs::write(&p, b).unwrap();
    let log = reopen(d.path()).unwrap();
    assert!(matches!(log.verify_storage(), Err(Error::Corrupt(_))));
    // ...and it does produce inclusion proofs that fail to verify.
    let root = log.root().unwrap();
    let p = log.inclusion_proof(1, 4).unwrap();
    let leaf1 = tlog_rs::hash::leaf_hash(&log.entry(1).unwrap());
    assert!(p.verify(&leaf1, &root).is_err());
}

#[test]
fn bad_head_is_an_error() {
    let d = tempfile::tempdir().unwrap();
    drop(file_log(d.path(), 2));
    // Claims more entries than exist.
    let head = fs::read_to_string(d.path().join("HEAD")).unwrap();
    fs::write(d.path().join("HEAD"), head.replace("\n2\n", "\n3\n")).unwrap();
    assert!(matches!(reopen(d.path()), Err(Error::Corrupt(_))));
    // Wrong root.
    let d2 = tempfile::tempdir().unwrap();
    drop(file_log(d2.path(), 2));
    let head = fs::read_to_string(d2.path().join("HEAD")).unwrap();
    let mut lines: Vec<&str> = head.lines().collect();
    let bad_root = "00".repeat(32);
    lines[2] = &bad_root;
    fs::write(d2.path().join("HEAD"), lines.join("\n") + "\n").unwrap();
    assert!(matches!(reopen(d2.path()), Err(Error::Corrupt(_))));
}

#[test]
fn file_and_memory_agree_on_larger_log() {
    let d = tempfile::tempdir().unwrap();
    let mut f = file_log(d.path(), 0);
    let mut m = Log::new(MemoryStorage::new());
    for chunk in entries(0..2000).chunks(97) {
        f.append_batch(chunk).unwrap();
        m.append_batch(chunk).unwrap();
    }
    drop(f);
    let f = reopen(d.path()).unwrap();
    assert_eq!(f.root().unwrap(), m.root().unwrap());
    for (i, n) in [(0, 2000), (1999, 2000), (1023, 1024), (700, 1500)] {
        assert_eq!(
            f.inclusion_proof(i, n).unwrap(),
            m.inclusion_proof(i, n).unwrap()
        );
    }
    for (a, b) in [(1, 2000), (1024, 2000), (999, 1001)] {
        assert_eq!(
            f.consistency_proof(a, b).unwrap(),
            m.consistency_proof(a, b).unwrap()
        );
    }
    f.verify_storage().unwrap();
}

#[test]
fn oversized_entry_is_rejected_without_side_effects() {
    let d = tempfile::tempdir().unwrap();
    let mut log = file_log(d.path(), 1);
    let big = vec![0u8; tlog_rs::MAX_ENTRY_SIZE + 1];
    assert!(matches!(log.append(&big), Err(Error::EntryTooLarge { .. })));
    assert_eq!(log.size(), 1);
    log.append(b"still works").unwrap();
}
