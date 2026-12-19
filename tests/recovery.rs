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
    let base_index = fs::read(template.path().join("index.dat")).unwrap();
    let want_root = reopen(template.path()).unwrap().root().unwrap();

    // Perform the next append for real, then roll HEAD back.
    {
        let mut log = reopen(template.path()).unwrap();
        log.append_batch(&entries(committed..committed + 3))
            .unwrap();
    }
    let full_entries = fs::read(template.path().join("entries.dat")).unwrap();
    let full_hashes = fs::read(template.path().join("hashes.dat")).unwrap();
    let full_index = fs::read(template.path().join("index.dat")).unwrap();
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
            fs::write(d.path().join("index.dat"), &base_index).unwrap();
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
            assert_eq!(fs::read(d.path().join("index.dat")).unwrap(), full_index);
            cases += 1;
        }
    }
    assert!(cases > 100);
}

/// The index is written after the entries and before the hashes, so a
/// crash can leave a torn index tail with the entries complete. Every
/// prefix of the uncommitted slots must be discarded, and a missing index
/// must be rebuilt, without changing the committed state.
#[test]
fn every_torn_prefix_of_uncommitted_index_slots_is_discarded() {
    let template = tempfile::tempdir().unwrap();
    let committed = 5;
    drop(file_log(template.path(), committed));
    let head = fs::read(template.path().join("HEAD")).unwrap();
    let base_hashes = fs::read(template.path().join("hashes.dat")).unwrap();
    let base_index = fs::read(template.path().join("index.dat")).unwrap();
    let want_root = reopen(template.path()).unwrap().root().unwrap();
    {
        let mut log = reopen(template.path()).unwrap();
        log.append_batch(&entries(committed..committed + 3))
            .unwrap();
    }
    let full_entries = fs::read(template.path().join("entries.dat")).unwrap();
    let full_index = fs::read(template.path().join("index.dat")).unwrap();

    let mut variants: Vec<Option<usize>> = vec![None];
    variants.extend((base_index.len()..=full_index.len()).map(Some));
    for idx_len in variants {
        let d = tempfile::tempdir().unwrap();
        fs::write(d.path().join("HEAD"), &head).unwrap();
        fs::write(d.path().join("entries.dat"), &full_entries).unwrap();
        fs::write(d.path().join("hashes.dat"), &base_hashes).unwrap();
        if let Some(n) = idx_len {
            fs::write(d.path().join("index.dat"), &full_index[..n]).unwrap();
        }
        let log = reopen(d.path()).unwrap();
        assert_eq!(log.size(), committed as u64);
        assert_eq!(log.root().unwrap(), want_root);
        let r = log.storage().recovery();
        match idx_len {
            None => assert_eq!(r.rebuilt_index_slots, committed as u64),
            Some(n) => {
                assert_eq!(r.rebuilt_index_slots, 0);
                assert_eq!(r.discarded_index_bytes, (n - base_index.len()) as u64);
            }
        }
        assert_eq!(fs::read(d.path().join("index.dat")).unwrap(), base_index);
        log.verify_storage().unwrap();
    }
}

#[test]
fn zero_filled_tail_is_discarded() {
    // Some file systems can expose allocated-but-unwritten blocks as zeros
    // after a crash.
    let d = tempfile::tempdir().unwrap();
    drop(file_log(d.path(), 3));
    append_bytes(&d.path().join("entries.dat"), &[0u8; 4096]);
    append_bytes(&d.path().join("hashes.dat"), &[0u8; 4096]);
    append_bytes(&d.path().join("index.dat"), &[0u8; 4096]);
    let log = reopen(d.path()).unwrap();
    assert_eq!(log.size(), 3);
    assert_eq!(log.storage().recovery().discarded_entry_bytes, 4096);
    assert_eq!(log.storage().recovery().discarded_hash_bytes, 4096);
    assert_eq!(log.storage().recovery().discarded_index_bytes, 4096);
    assert_eq!(log.storage().recovery().rebuilt_index_slots, 0);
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

// ---- index.dat ----

const SLOT: usize = 16;
const MAGIC: usize = 8;

fn all_entries(log: &Log<FileStorage>) -> Vec<Vec<u8>> {
    (0..log.size()).map(|i| log.entry(i).unwrap()).collect()
}

/// A log of `n` entries appended in uneven batches, closed.
fn index_fixture(dir: &Path, n: usize) -> Vec<u8> {
    let mut log = file_log(dir, 0);
    for chunk in entries(0..n).chunks(7) {
        log.append_batch(chunk).unwrap();
    }
    drop(log);
    fs::read(dir.join("index.dat")).unwrap()
}

/// Logs written before `index.dat` existed have only `entries.dat`,
/// `hashes.dat` and `HEAD`. Opening one builds the index once.
#[test]
fn log_without_index_is_upgraded_on_open() {
    let d = tempfile::tempdir().unwrap();
    let want_index = index_fixture(d.path(), 50);
    fs::remove_file(d.path().join("index.dat")).unwrap();

    let log = reopen(d.path()).unwrap();
    let r = log.storage().recovery();
    assert_eq!(r.rebuilt_index_slots, 50);
    assert_eq!(r.discarded_index_bytes, 0);
    assert_eq!(all_entries(&log), entries(0..50));
    log.verify_storage().unwrap();
    drop(log);
    assert_eq!(fs::read(d.path().join("index.dat")).unwrap(), want_index);
    assert!(reopen(d.path()).unwrap().storage().recovery().is_clean());
}

/// Truncating a committed index at any byte (including inside the header)
/// is repaired by rebuilding exactly the missing slots.
#[test]
fn every_truncation_of_the_index_is_rebuilt() {
    let n = 12;
    let template = tempfile::tempdir().unwrap();
    let want_index = index_fixture(template.path(), n);
    let want_root = reopen(template.path()).unwrap().root().unwrap();
    assert_eq!(want_index.len(), MAGIC + n * SLOT);

    for len in 0..want_index.len() {
        let d = tempfile::tempdir().unwrap();
        for f in ["HEAD", "entries.dat", "hashes.dat"] {
            fs::copy(template.path().join(f), d.path().join(f)).unwrap();
        }
        fs::write(d.path().join("index.dat"), &want_index[..len]).unwrap();

        let log = reopen(d.path()).unwrap();
        let (kept, discarded) = if len < MAGIC {
            (0, len)
        } else {
            let k = (len - MAGIC) / SLOT;
            (k, len - MAGIC - k * SLOT)
        };
        let r = log.storage().recovery();
        assert_eq!(r.rebuilt_index_slots, (n - kept) as u64, "len {len}");
        assert_eq!(r.discarded_index_bytes, discarded as u64, "len {len}");
        assert_eq!(log.root().unwrap(), want_root);
        assert_eq!(all_entries(&log), entries(0..n));
        drop(log);
        assert_eq!(fs::read(d.path().join("index.dat")).unwrap(), want_index);
    }
}

/// Damage to the last committed slot, or to the header, is caught on open
/// and the whole index is rebuilt from `entries.dat`.
#[test]
fn damaged_last_slot_or_header_is_rebuilt() {
    let n = 9;
    let template = tempfile::tempdir().unwrap();
    let want_index = index_fixture(template.path(), n);
    let last = MAGIC + (n - 1) * SLOT;
    let positions = (0..MAGIC).chain(last..last + SLOT);
    for pos in positions {
        let d = tempfile::tempdir().unwrap();
        for f in ["HEAD", "entries.dat", "hashes.dat"] {
            fs::copy(template.path().join(f), d.path().join(f)).unwrap();
        }
        let mut idx = want_index.clone();
        idx[pos] ^= 0x01;
        fs::write(d.path().join("index.dat"), &idx).unwrap();

        let log = reopen(d.path()).unwrap();
        assert_eq!(
            log.storage().recovery().rebuilt_index_slots,
            n as u64,
            "byte {pos}"
        );
        assert_eq!(all_entries(&log), entries(0..n));
        drop(log);
        assert_eq!(fs::read(d.path().join("index.dat")).unwrap(), want_index);
    }
}

/// A slot that points at the wrong place (here: the next record) must not
/// be trusted, even if the record there is intact. A whole slot copied from
/// another position fails the slot CRC, which covers the position.
#[test]
fn slot_from_another_position_is_rejected() {
    let d = tempfile::tempdir().unwrap();
    index_fixture(d.path(), 9);
    let p = d.path().join("index.dat");
    let mut idx = fs::read(&p).unwrap();
    let (s2, s3) = (MAGIC + 2 * SLOT, MAGIC + 3 * SLOT);
    let slot3 = idx[s3..s3 + SLOT].to_vec();
    idx[s2..s2 + SLOT].copy_from_slice(&slot3);
    fs::write(&p, idx).unwrap();

    let log = reopen(d.path()).unwrap();
    assert!(matches!(log.entry(2), Err(Error::Corrupt(_))));
    assert_eq!(log.entry(3).unwrap(), b"entry number 3");
}

/// Open only checks the last slot, so damage further down is found when
/// the slot is read: the read fails instead of returning other bytes, and
/// `verify_storage` (`tlog check`) reports it. Removing the index repairs
/// it.
#[test]
fn damaged_interior_slot_is_reported_on_read() {
    let n = 9;
    for byte in 0..SLOT {
        let d = tempfile::tempdir().unwrap();
        index_fixture(d.path(), n);
        let p = d.path().join("index.dat");
        let mut idx = fs::read(&p).unwrap();
        idx[MAGIC + 4 * SLOT + byte] ^= 0x01;
        fs::write(&p, idx).unwrap();

        let log = reopen(d.path()).unwrap();
        assert!(log.storage().recovery().is_clean());
        assert!(
            matches!(log.entry(4), Err(Error::Corrupt(_))),
            "byte {byte}"
        );
        assert_eq!(log.entry(3).unwrap(), b"entry number 3");
        assert!(matches!(log.verify_storage(), Err(Error::Corrupt(_))));
        drop(log);

        fs::remove_file(&p).unwrap();
        let log = reopen(d.path()).unwrap();
        assert_eq!(log.storage().recovery().rebuilt_index_slots, n as u64);
        log.verify_storage().unwrap();
    }
}

/// Damage to a committed record other than the last is no longer found on
/// open (that would mean reading the whole file), but reading the entry and
/// `verify_storage` report it.
#[test]
fn interior_entry_corruption_is_reported_on_read() {
    let d = tempfile::tempdir().unwrap();
    index_fixture(d.path(), 9);
    let p = d.path().join("entries.dat");
    let mut b = fs::read(&p).unwrap();
    // The data of entry 0 starts right after the magic and its header.
    b[MAGIC + 8] ^= 0x01;
    fs::write(&p, b).unwrap();

    let log = reopen(d.path()).unwrap();
    assert!(matches!(log.entry(0), Err(Error::Corrupt(_))));
    assert!(matches!(log.verify_storage(), Err(Error::Corrupt(_))));
    drop(log);
    // A rebuild scans every record, so there it is an error on open.
    fs::remove_file(d.path().join("index.dat")).unwrap();
    assert!(matches!(reopen(d.path()), Err(Error::Corrupt(_))));
}

/// Reopening between appends uses the stored index (nothing is rebuilt)
/// and ends with the same files as one long session.
#[test]
fn reopen_after_appends_keeps_the_index() {
    let one = tempfile::tempdir().unwrap();
    let many = tempfile::tempdir().unwrap();
    let mut a = file_log(one.path(), 0);
    drop(file_log(many.path(), 0));
    for (k, chunk) in entries(0..120).chunks(13).enumerate() {
        a.append_batch(chunk).unwrap();
        let mut b = reopen(many.path()).unwrap();
        assert!(b.storage().recovery().is_clean(), "reopen {k}");
        b.append_batch(chunk).unwrap();
        assert_eq!(b.root().unwrap(), a.root().unwrap());
    }
    drop(a);
    let b = reopen(many.path()).unwrap();
    assert!(b.storage().recovery().is_clean());
    assert_eq!(all_entries(&b), entries(0..120));
    b.verify_storage().unwrap();
    for f in ["entries.dat", "index.dat", "hashes.dat", "HEAD"] {
        assert_eq!(
            fs::read(one.path().join(f)).unwrap(),
            fs::read(many.path().join(f)).unwrap(),
            "{f}"
        );
    }
}

/// An empty log reopens without touching its index, and garbage slots
/// past the committed size are cut back.
#[test]
fn empty_log_with_index_is_clean_and_extra_slots_are_dropped() {
    let d = tempfile::tempdir().unwrap();
    drop(file_log(d.path(), 0));
    assert!(reopen(d.path()).unwrap().storage().recovery().is_clean());
    append_bytes(&d.path().join("index.dat"), &[0xAB; SLOT * 2]);
    let log = reopen(d.path()).unwrap();
    assert_eq!(
        log.storage().recovery().discarded_index_bytes,
        (SLOT * 2) as u64
    );
    assert_eq!(log.size(), 0);
}
