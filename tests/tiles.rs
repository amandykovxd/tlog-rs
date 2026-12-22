//! Tests of the C2SP `tlog-tiles` layout, of exporting a log to a directory
//! and of reading that back.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::slice;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::SystemTime;

use tlog_rs::checkpoint::{Checkpoint, open_checkpoint};
use tlog_rs::hash::{Hash, leaf_hash, node_hash};
use tlog_rs::note::{Cosigner, Signer, Verifier};
use tlog_rs::storage::{FileStorage, MemoryStorage, Storage};
use tlog_rs::tiles::{
    Exported, MAX_BUNDLE_ENTRY_SIZE, Tile, TileKind, TileReader, Verified, export, read_checkpoint,
};
use tlog_rs::tree::stored_hash_index;
use tlog_rs::{Error, Log, Result};

/// Entries of different lengths; every fifth one is empty.
fn entries(range: std::ops::Range<u64>) -> Vec<Vec<u8>> {
    range
        .map(|i| format!("entry {i} ").repeat(i as usize % 5).into_bytes())
        .collect()
}

fn memory_log(size: u64) -> Log<MemoryStorage> {
    let mut log = Log::new(MemoryStorage::new());
    log.append_batch(&entries(0..size)).unwrap();
    log
}

/// `MTH` as RFC 6962 section 2.1 defines it, over leaf hashes.
fn mth(d: &[Hash]) -> Hash {
    match d.len() {
        0 => Hash::EMPTY,
        1 => d[0],
        n => {
            let k = n.next_power_of_two() / 2;
            node_hash(&mth(&d[..k]), &mth(&d[k..]))
        }
    }
}

/// Every tile equals its definition in the spec, computed naively from the
/// entries: `MTH(D[(n * 256 + i) * 256**l : (n * 256 + i + 1) * 256**l])`.
#[test]
fn tiles_match_their_definition() {
    for size in [1, 2, 255, 256, 257, 700, 65_536 + 300] {
        let log = memory_log(size);
        let entries = entries(0..size);
        let leaves: Vec<Hash> = entries.iter().map(|e| leaf_hash(e)).collect();
        for tile in Tile::added(0, size) {
            let mut want = Vec::new();
            for i in (tile.index() as usize * 256..).take(tile.width()) {
                match tile.kind() {
                    TileKind::Entries => {
                        want.extend((entries[i].len() as u16).to_be_bytes());
                        want.extend(&entries[i]);
                    }
                    TileKind::Hashes(level) => {
                        let span = 256usize.pow(level.into());
                        want.extend(mth(&leaves[i * span..(i + 1) * span]).0);
                    }
                }
            }
            let got = log.tile(&tile).unwrap();
            assert!(got == want, "{} in a tree of size {size}", tile.path());
        }
    }
}

#[test]
fn entries_up_to_65535_bytes_fit_in_a_bundle() {
    assert_eq!(MAX_BUNDLE_ENTRY_SIZE, 65_535);
    let mut log = memory_log(3);
    log.append(&[7; 65_535]).unwrap();
    let bundle = Tile::new(TileKind::Entries, 0, 4).unwrap();
    let bytes = log.tile(&bundle).unwrap();
    assert_eq!(bytes[bytes.len() - 65_537..][..3], [0xff, 0xff, 7]);

    // One byte more does not fit, and is not cut short.
    log.append(&[7; 65_536]).unwrap();
    let bundle = Tile::new(TileKind::Entries, 0, 5).unwrap();
    let err = log.tile(&bundle).unwrap_err();
    assert!(matches!(
        err,
        Error::EntryTooLargeForBundle {
            index: 4,
            size: 65_536
        }
    ));
    assert_eq!(
        err.to_string(),
        "entry 4 is 65536 bytes, but a tlog-tiles entry bundle holds at most 65535 bytes \
         per entry; only trees up to size 4 can be exported"
    );
}

/// Damage that opening the log does not notice must not end up in a tile.
#[test]
fn damaged_logs_do_not_produce_tiles() {
    let d = tempfile::tempdir().unwrap();
    let mut log = Log::new(FileStorage::create(d.path()).unwrap());
    log.append_batch(&entries(0..600)).unwrap();
    drop(log);
    let path = d.path().join("hashes.dat");
    let mut hashes = fs::read(&path).unwrap();
    hashes[8 + 32 * stored_hash_index(0, 5) as usize] ^= 1;
    fs::write(&path, hashes).unwrap();

    let log = Log::new(FileStorage::open(d.path()).unwrap());
    let tile = |kind, index| log.tile(&Tile::new(kind, index, 600).unwrap());
    for kind in [TileKind::Entries, TileKind::Hashes(0)] {
        assert!(matches!(tile(kind, 0), Err(Error::Corrupt(_))));
        assert!(tile(kind, 1).is_ok());
        assert!(tile(kind, 2).is_ok());
    }
}

const ORIGIN: &str = "example.com/tiles";

fn checkpoint(log: &Log<impl Storage>, size: u64) -> Checkpoint {
    Checkpoint {
        origin: ORIGIN.into(),
        size,
        root: log.root_at(size).unwrap(),
        extensions: vec![],
    }
}

/// Writes every tile of the first `size` entries to `dir`.
fn write_tiles(log: &Log<impl Storage>, size: u64, dir: &Path) {
    for tile in Tile::added(0, size) {
        let path = dir.join(tile.path());
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, log.tile(&tile).unwrap()).unwrap();
    }
}

fn verify(dir: &Path, checkpoint: &Checkpoint) -> Result<Verified> {
    TileReader::open(dir, checkpoint)?.verify()
}

/// Entries of the log in `tests/data/tessera`, spelled as they are there.
const TESSERA_ORIGIN: &str = "example.com/log/testdata";
const TESSERA_ENTRIES: [&str; 15] = [
    "one", "two", "three", "four", "five", "six", "seven", "eit", "nain", "ten", "ileven", "twelf",
    "threeten", "fourten", "fivten",
];

fn tessera_log() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/tessera/log")
}

/// A directory that Tessera's own storage driver wrote, at each of its 16
/// checkpoints.
#[test]
fn reads_a_log_written_by_tessera() {
    let dir = tessera_log();
    let key = "example.com/log/testdata+33d7b496+AeHTu4Q3hEIMHNqc6fASMsq3rKNx280NI+oO5xCFkkSx";
    let key = Verifier::from_vkey(key).unwrap();
    for size in 0..=15 {
        let note = fs::read(dir.join(format!("checkpoint.{size}"))).unwrap();
        let signed = open_checkpoint(&note, slice::from_ref(&key), None).unwrap();
        assert_eq!(signed.checkpoint.size, size);
        let reader = TileReader::open(&dir, &signed.checkpoint).unwrap();
        let tiles = u64::from(size > 0);
        assert_eq!(
            reader.verify().unwrap(),
            Verified {
                entries: size,
                bundles: tiles,
                hash_tiles: tiles
            }
        );
        for (index, want) in (0..size).zip(TESSERA_ENTRIES) {
            assert_eq!(reader.entry(index).unwrap(), want.as_bytes());
        }
    }
    let latest = read_checkpoint(&dir).unwrap().unwrap();
    assert_eq!(latest, fs::read(dir.join("checkpoint.15")).unwrap());
    assert_eq!(read_checkpoint(dir.join("tile")).unwrap(), None);
}

#[test]
fn reads_trees_around_tile_boundaries() {
    for size in [
        0, 1, 2, 255, 256, 257, 511, 512, 513, 65_535, 65_536, 65_537,
    ] {
        let d = tempfile::tempdir().unwrap();
        let log = memory_log(size);
        write_tiles(&log, size, d.path());
        let reader = TileReader::open(d.path(), &checkpoint(&log, size)).unwrap();
        assert_eq!(reader.size(), size);
        // Unoptimized builds take seconds for a tree of 65,536 entries, so
        // only one of that size is checked completely.
        if !matches!(size, 65_535 | 65_536) {
            let bundles = size.div_ceil(256);
            let hash_tiles = Tile::added(0, size).count() as u64 - bundles;
            let want = Verified {
                entries: size,
                bundles,
                hash_tiles,
            };
            assert_eq!(reader.verify().unwrap(), want);
        }
        for index in [0, 1, 254, 255, 256, size / 2, size.saturating_sub(1)] {
            if index < size {
                let proof = reader.inclusion_proof(index).unwrap();
                assert_eq!(proof, log.inclusion_proof(index, size).unwrap());
                assert_eq!(reader.entry(index).unwrap(), log.entry(index).unwrap());
            }
        }
        for index in [size, size + 1, size + 256, u64::MAX] {
            let proof = reader.inclusion_proof(index);
            assert!(matches!(proof, Err(Error::OutOfRange(_))), "{index}");
            let entry = reader.entry(index);
            assert!(matches!(entry, Err(Error::OutOfRange(_))), "{index}");
        }
    }
}

/// Logs may delete a partial tile once the complete tile exists, so clients
/// with an older checkpoint have to make do with the complete one.
#[test]
fn complete_tiles_stand_in_for_deleted_partial_tiles() {
    let d = tempfile::tempdir().unwrap();
    let log = memory_log(600);
    write_tiles(&log, 600, d.path());
    for size in [1, 255, 256, 300, 511] {
        // The level 1 tile is still partial in the larger tree, so this one
        // has to be there.
        if let Some(tile) = Tile::new(TileKind::Hashes(1), 0, size) {
            fs::write(d.path().join(tile.path()), log.tile(&tile).unwrap()).unwrap();
        }
        let verified = verify(d.path(), &checkpoint(&log, size)).unwrap();
        assert_eq!(verified.entries, size);
    }
    // Neither the partial tile for this size nor a complete one exists.
    let err = verify(d.path(), &checkpoint(&log, 550)).unwrap_err();
    assert_eq!(
        err.to_string(),
        "verification failed: tile/0/002.p/38 is missing"
    );
}

/// Changing any one byte of any file must be noticed.
#[test]
fn every_changed_byte_is_noticed() {
    let d = tempfile::tempdir().unwrap();
    let log = memory_log(7);
    let cp = checkpoint(&log, 7);
    write_tiles(&log, 7, d.path());
    let mut changed = 0;
    for tile in Tile::added(0, 7) {
        let path = d.path().join(tile.path());
        let good = fs::read(&path).unwrap();
        for i in 0..good.len() {
            for flip in [0x01, 0x80, 0xff] {
                let mut bad = good.clone();
                bad[i] ^= flip;
                fs::write(&path, bad).unwrap();
                assert!(verify(d.path(), &cp).is_err(), "{} byte {i}", tile.path());
                changed += 1;
            }
        }
        fs::write(&path, good).unwrap();
    }
    // 7 hashes, and 7 entries of 88 bytes in total with their lengths.
    assert_eq!(changed, 3 * (7 * 32 + 7 * 2 + 88));
    verify(d.path(), &cp).unwrap();
}

/// The same for a tree with complete tiles and two levels, with a sample of
/// the bytes, and for files that are cut short, extended, swapped or gone.
#[test]
fn damaged_files_are_noticed() {
    let d = tempfile::tempdir().unwrap();
    let log = memory_log(600);
    let cp = checkpoint(&log, 600);
    write_tiles(&log, 600, d.path());
    let tiles: Vec<_> = Tile::added(0, 600).collect();
    assert_eq!(tiles.len(), 7);
    for tile in &tiles {
        let path = d.path().join(tile.path());
        let good = fs::read(&path).unwrap();
        let mut bad = Vec::new();
        for i in (0..good.len()).step_by(good.len() / 7) {
            bad.push(good.clone());
            bad.last_mut().unwrap()[i] ^= 1;
        }
        for cut in [1, 2, 32, good.len()] {
            bad.push(good[..good.len() - cut].to_vec());
        }
        for extra in [1, 2, 32] {
            bad.push([&good[..], &vec![0; extra]].concat());
        }
        for bad in bad {
            fs::write(&path, bad).unwrap();
            let err = verify(d.path(), &cp).unwrap_err();
            assert!(matches!(err, Error::Verification(_) | Error::Malformed(_)));
        }
        fs::remove_file(&path).unwrap();
        let err = verify(d.path(), &cp).unwrap_err().to_string();
        assert!(
            err.ends_with(&format!("{} is missing", tile.path())),
            "{err}"
        );
        fs::write(&path, good).unwrap();
    }

    for dir in ["tile/entries", "tile/0"] {
        let [a, b, tmp] = ["000", "001", "tmp"].map(|f| d.path().join(dir).join(f));
        let swap = || {
            fs::rename(&a, &tmp).unwrap();
            fs::rename(&b, &a).unwrap();
            fs::rename(&tmp, &b).unwrap();
        };
        swap();
        assert!(verify(d.path(), &cp).is_err());
        swap();
    }
    verify(d.path(), &cp).unwrap();
}

/// An entry that was replaced together with its hash in the tile. The two
/// agree, so only the proof against the root can tell.
#[test]
fn single_reads_are_checked_against_the_root() {
    let d = tempfile::tempdir().unwrap();
    let log = memory_log(600);
    let cp = checkpoint(&log, 600);
    write_tiles(&log, 600, d.path());
    let mut changed = entries(0..600);
    changed[5] = b"another entry".to_vec();
    let mut other = Log::new(MemoryStorage::new());
    other.append_batch(&changed).unwrap();
    for kind in [TileKind::Entries, TileKind::Hashes(0)] {
        let tile = Tile::new(kind, 0, 600).unwrap();
        fs::write(d.path().join(tile.path()), other.tile(&tile).unwrap()).unwrap();
    }

    let reader = TileReader::open(d.path(), &cp).unwrap();
    assert!(matches!(reader.entry(5), Err(Error::Verification(_))));
    // Every proof in this tile needs the hash of entry 5 or one above it.
    for index in [4, 5, 6, 255] {
        let proof = reader.inclusion_proof(index);
        assert!(matches!(proof, Err(Error::Verification(_))), "{index}");
    }
    let proof = reader.inclusion_proof(256).unwrap();
    assert_eq!(proof, log.inclusion_proof(256, 600).unwrap());
    let err = reader.verify().unwrap_err().to_string();
    assert!(err.contains("tile/0/000 does not match"), "{err}");
}

/// Tiles that are consistent with each other, but of another log.
#[test]
fn another_tree_is_noticed() {
    let d = tempfile::tempdir().unwrap();
    let mut other = entries(0..600);
    other[17] = b"rewritten".to_vec();
    let mut forged = Log::new(MemoryStorage::new());
    forged.append_batch(&other).unwrap();
    write_tiles(&forged, 600, d.path());
    verify(d.path(), &checkpoint(&forged, 600)).unwrap();
    let err = verify(d.path(), &checkpoint(&memory_log(600), 600)).unwrap_err();
    assert!(err.to_string().contains("the tiles yield root"), "{err}");
}

/// A signed tree size that the directory cannot back up must not make the
/// reader overflow, allocate or loop.
#[test]
fn huge_trees_fail_at_once() {
    let d = tempfile::tempdir().unwrap();
    let log = memory_log(3);
    write_tiles(&log, 3, d.path());
    let mut cp = checkpoint(&log, 3);
    cp.size = i64::MAX as u64;
    let err = verify(d.path(), &cp).unwrap_err().to_string();
    assert!(err.ends_with("tile/7/000.p/127 is missing"), "{err}");
    for size in [1 << 63, u64::MAX] {
        cp.size = size;
        let err = verify(d.path(), &cp).unwrap_err();
        assert!(matches!(err, Error::OutOfRange(_)));
    }
}

/// Files that would block, never end or fill the memory if they were just
/// opened and read.
#[cfg(unix)]
#[test]
fn unusual_files_are_not_read() {
    use std::os::unix::fs::symlink;
    use std::process::Command;

    let d = tempfile::tempdir().unwrap();
    let log = memory_log(3);
    let cp = checkpoint(&log, 3);
    write_tiles(&log, 3, d.path());
    fs::write(d.path().join("checkpoint"), "").unwrap();
    for file in ["tile/0/000.p/3", "tile/entries/000.p/3", "checkpoint"] {
        let path = d.path().join(file);
        let good = fs::read(&path).unwrap();
        let attempt = || match file {
            "checkpoint" => read_checkpoint(d.path()).unwrap_err().to_string(),
            _ => verify(d.path(), &cp).unwrap_err().to_string(),
        };

        fs::remove_file(&path).unwrap();
        fs::create_dir(&path).unwrap();
        assert!(attempt().ends_with("not a regular file"));
        fs::remove_dir(&path).unwrap();

        symlink("/dev/zero", &path).unwrap();
        assert!(attempt().ends_with("not a regular file"));
        fs::remove_file(&path).unwrap();

        assert!(
            Command::new("mkfifo")
                .arg(&path)
                .status()
                .unwrap()
                .success()
        );
        assert!(attempt().ends_with("not a regular file"));
        fs::remove_file(&path).unwrap();

        // Sparse, so it takes up no space.
        fs::File::create(&path).unwrap().set_len(1 << 32).unwrap();
        let err = attempt();
        assert!(err.contains("is longer than"), "{err}");
        fs::write(&path, good).unwrap();
    }
    verify(d.path(), &cp).unwrap();
}

fn signer() -> Signer {
    Signer::from_seed(ORIGIN, &[7; 32]).unwrap()
}

fn signed(log: &Log<impl Storage>, size: u64) -> String {
    checkpoint(log, size).sign(&[&signer()]).unwrap()
}

/// Exports the first `size` entries.
fn export_size(log: &Log<impl Storage>, size: u64, dir: &Path) -> Result<Exported> {
    export(log, dir, &signed(log, size), &signer().verifier())
}

/// The checkpoint in `dir`, after verifying it and everything it needs.
fn published(dir: &Path) -> Result<Checkpoint> {
    let note = read_checkpoint(dir)?.expect("no checkpoint");
    let cp = open_checkpoint(&note, &[signer().verifier()], Some(ORIGIN))?.checkpoint;
    verify(dir, &cp)?;
    Ok(cp)
}

/// All files below `dir` but the lock file, by relative path.
fn files(dir: &Path) -> BTreeMap<String, Vec<u8>> {
    let mut files = BTreeMap::new();
    let mut dirs = vec![dir.to_owned()];
    while let Some(d) = dirs.pop() {
        for entry in fs::read_dir(d).unwrap() {
            let path = entry.unwrap().path();
            let name = path.strip_prefix(dir).unwrap().to_str().unwrap();
            if path.is_dir() {
                dirs.push(path);
            } else if name != "LOCK" {
                files.insert(name.to_owned(), fs::read(&path).unwrap());
            }
        }
    }
    files
}

/// Exporting after every append gives the same files, byte for byte, as
/// Tessera has written for the same entries and key.
#[test]
fn exports_what_tessera_writes() {
    let key = "PRIVATE+KEY+example.com/log/testdata+33d7b496+\
               AeymY/SZAX0jZcJ8enZ5FY1Dz+wTML2yWSkK+9DSF3eg";
    let signer = Signer::from_skey(key).unwrap();
    let d = tempfile::tempdir().unwrap();
    let mut log = Log::new(MemoryStorage::new());
    let mut want = files(&tessera_log());
    for size in 0..=15 {
        if size > 0 {
            log.append(TESSERA_ENTRIES[size - 1].as_bytes()).unwrap();
        }
        let checkpoint = log.checkpoint(TESSERA_ORIGIN).unwrap();
        let note = checkpoint.sign(&[&signer]).unwrap();
        export(&log, d.path(), &note, &signer.verifier()).unwrap();
        let published = fs::read(d.path().join("checkpoint")).unwrap();
        assert!(want.remove(&format!("checkpoint.{size}")) == Some(published));
    }
    assert!(files(d.path()) == want);
}

/// Every export writes the new tiles only, never touches a file that is
/// already there, and leaves the checkpoints that were exported before
/// readable.
#[test]
fn repeated_exports_are_incremental() {
    let d = tempfile::tempdir().unwrap();
    let dir = d.path().join("not/there/yet");
    let log = memory_log(1300);
    let modified = |name: &str| fs::metadata(dir.join(name)).unwrap().modified().unwrap();
    // Every tile that was ever written, and when.
    let mut written: BTreeMap<String, SystemTime> = BTreeMap::new();
    let sizes = [0, 1, 200, 256, 257, 511, 512, 700, 1024, 1300];
    let mut old = 0;
    for size in sizes {
        let exported = export_size(&log, size, &dir).unwrap();
        let added: Vec<_> = Tile::added(old, size).map(|t| t.path()).collect();
        assert_eq!(exported.written, added.len() as u64);
        for name in added {
            let time = modified(&name);
            assert!(written.insert(name, time).is_none());
        }
        let files = files(&dir);
        for tile in Tile::added(0, size) {
            assert!(files[&tile.path()] == log.tile(&tile).unwrap());
        }
        for (name, time) in &written {
            if files.contains_key(name) {
                assert_eq!(modified(name), *time, "{name} was rewritten at {size}");
            } else {
                let (complete, _) = name.rsplit_once(".p/").unwrap();
                assert!(files.contains_key(complete), "{name} is gone at {size}");
            }
        }
        for name in files.keys() {
            assert!(name == "checkpoint" || written.contains_key(name), "{name}");
        }

        // There is nothing to do the second time.
        let time = modified("checkpoint");
        let again = export_size(&log, size, &dir).unwrap();
        assert_eq!(again, Exported::default());
        assert_eq!(modified("checkpoint"), time);
        assert_eq!(published(&dir).unwrap().size, size);
        old = size;
    }
    for size in sizes {
        verify(&dir, &checkpoint(&log, size)).unwrap();
    }
}

/// Partial tiles stay until the complete tile has been published.
#[test]
fn outdated_partial_tiles_are_deleted() {
    let d = tempfile::tempdir().unwrap();
    let log = memory_log(600);
    let partial = |dir: &str| match fs::read_dir(d.path().join(dir)) {
        Ok(files) => files.count(),
        Err(_) => 0,
    };
    for size in [10, 100, 255] {
        assert_eq!(export_size(&log, size, d.path()).unwrap().deleted, 0);
    }
    assert_eq!(partial("tile/0/000.p"), 3);
    assert_eq!(partial("tile/entries/000.p"), 3);
    assert_eq!(export_size(&log, 300, d.path()).unwrap().deleted, 6);
    assert_eq!(partial("tile/0/000.p"), 0);
    assert_eq!(partial("tile/entries/000.p"), 0);
    assert_eq!(partial("tile/0/001.p"), 1);
    assert_eq!(export_size(&log, 600, d.path()).unwrap().deleted, 2);
    // Tile 0 of level 1 is not complete before the tree has 65,536 entries.
    assert_eq!(partial("tile/1/000.p"), 2);
}

/// Such an entry must not be cut short, and does not affect what was or can
/// be exported without it.
#[test]
fn entries_too_large_for_a_bundle_stop_the_export() {
    let mut log = memory_log(299);
    log.append(&[1; 65_535]).unwrap();
    log.append(&[2; 65_536]).unwrap();
    log.append_batch(&entries(0..300)).unwrap();
    let [old, new] = [(), ()].map(|()| tempfile::tempdir().unwrap());
    export_size(&log, 280, old.path()).unwrap();
    let before = files(old.path());
    for d in [&old, &new] {
        let err = export_size(&log, 601, d.path()).unwrap_err();
        assert!(matches!(
            err,
            Error::EntryTooLargeForBundle {
                index: 300,
                size: 65_536
            }
        ));
    }
    assert_eq!(published(old.path()).unwrap().size, 280);
    assert!(
        before
            .iter()
            .all(|(n, c)| files(old.path()).get(n) == Some(c))
    );
    assert_eq!(read_checkpoint(new.path()).unwrap(), None);

    // The largest tree without it, with the largest entry that does fit.
    for d in [&old, &new] {
        export_size(&log, 300, d.path()).unwrap();
        let cp = published(d.path()).unwrap();
        let reader = TileReader::open(d.path(), &cp).unwrap();
        assert_eq!(reader.entry(299).unwrap(), [1; 65_535]);
    }
}

/// Clients that have seen a checkpoint must never be shown an older tree or
/// another one of the same log.
#[test]
fn refuses_to_replace_a_checkpoint_it_cannot_continue() {
    let d = tempfile::tempdir().unwrap();
    let log = memory_log(600);
    export_size(&log, 300, d.path()).unwrap();
    let before = files(d.path());
    let check = |result: Result<Exported>, want: &str| {
        let err = result.unwrap_err().to_string();
        assert!(err.contains(want), "{err}");
        assert!(files(d.path()) == before);
    };

    let smaller = export_size(&log, 299, d.path());
    check(smaller, "already has size 300, which is more than 299");

    let mut fork = memory_log(299);
    fork.append_batch(&entries(1000..1300)).unwrap();
    let fork = export_size(&fork, 599, d.path());
    check(fork, "has another root than this log at size 300");

    let key = Signer::from_seed(ORIGIN, &[8; 32]).unwrap();
    let note = checkpoint(&log, 600).sign(&[&key]).unwrap();
    let other_key = export(&log, d.path(), &note, &key.verifier());
    check(other_key, "is not from this log");

    let mut cp = checkpoint(&log, 600);
    cp.origin = "example.com/other".into();
    let note = cp.sign(&[&signer()]).unwrap();
    let other_origin = export(&log, d.path(), &note, &signer().verifier());
    check(other_origin, "is not from this log");

    export_size(&log, 600, d.path()).unwrap();
}

#[test]
fn refuses_checkpoints_of_another_tree() {
    let d = tempfile::tempdir().unwrap();
    let dir = d.path().join("out");
    let log = memory_log(300);
    let mut wrong_root = checkpoint(&log, 300);
    wrong_root.root = log.root_at(299).unwrap();
    let mut too_large = checkpoint(&log, 300);
    too_large.size = 301;
    for cp in [wrong_root, too_large] {
        let note = cp.sign(&[&signer()]).unwrap();
        assert!(export(&log, &dir, &note, &signer().verifier()).is_err());
    }
    // Not signed by the log.
    let key = Signer::from_seed(ORIGIN, &[8; 32]).unwrap();
    let note = checkpoint(&log, 300).sign(&[&key]).unwrap();
    assert!(export(&log, &dir, &note, &signer().verifier()).is_err());
    assert!(!dir.exists());
}

#[test]
fn never_overwrites_a_file() {
    let d = tempfile::tempdir().unwrap();
    let log = memory_log(300);
    let path = d.path().join("tile/0/000");
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, "something else").unwrap();
    let err = export_size(&log, 300, d.path()).unwrap_err().to_string();
    assert!(
        err.ends_with("tile/0/000 exists, but is not this log's tile"),
        "{err}"
    );
    assert_eq!(fs::read(&path).unwrap(), b"something else");
    assert_eq!(read_checkpoint(d.path()).unwrap(), None);
    fs::remove_file(&path).unwrap();
    export_size(&log, 300, d.path()).unwrap();
    published(d.path()).unwrap();
}

/// If the directory has lost a tile that the next checkpoint needs as well,
/// that is noticed before the checkpoint is published.
#[test]
fn damaged_directories_are_not_published() {
    let d = tempfile::tempdir().unwrap();
    let log = memory_log(310);
    export_size(&log, 300, d.path()).unwrap();
    fs::remove_file(d.path().join("tile/1/000.p/1")).unwrap();
    let old = read_checkpoint(d.path()).unwrap();
    let err = export_size(&log, 310, d.path()).unwrap_err().to_string();
    assert!(err.contains("tile/1/000.p/1 is missing"), "{err}");
    assert_eq!(read_checkpoint(d.path()).unwrap(), old);

    // The repair that the message suggests.
    fs::remove_file(d.path().join("checkpoint")).unwrap();
    export_size(&log, 310, d.path()).unwrap();
    assert_eq!(published(d.path()).unwrap().size, 310);
}

/// Exporting again must not take cosignatures off a published checkpoint.
#[test]
fn keeps_cosignatures() {
    let d = tempfile::tempdir().unwrap();
    let log = memory_log(3);
    let witness = Cosigner::from_seed("example.com/witness", &[9; 32]).unwrap();
    let plain = signed(&log, 3);
    let [old, new] =
        [1, 2].map(|time| plain.clone() + &checkpoint(&log, 3).cosign(&witness, time).unwrap());
    let publish = |note: &str| {
        export(&log, d.path(), note, &signer().verifier()).unwrap();
        String::from_utf8(read_checkpoint(d.path()).unwrap().unwrap()).unwrap()
    };
    assert_eq!(publish(&plain), plain);
    assert_eq!(publish(&old), old);
    assert_eq!(publish(&plain), old);
    assert_eq!(publish(&new), new);
}

#[test]
fn exports_to_one_directory_exclude_each_other() {
    let d = tempfile::tempdir().unwrap();
    let log = memory_log(3);
    export_size(&log, 2, d.path()).unwrap();
    let lock = fs::File::open(d.path().join("LOCK")).unwrap();
    lock.lock().unwrap();
    let err = export_size(&log, 3, d.path()).unwrap_err();
    assert!(matches!(err, Error::Locked(_)));
    drop(lock);
    export_size(&log, 3, d.path()).unwrap();
}

/// Someone who reads the directory while it is being updated always finds a
/// checkpoint with all of its tiles.
#[test]
fn readers_are_not_disturbed_by_exports() {
    let d = tempfile::tempdir().unwrap();
    let log = memory_log(1200);
    export_size(&log, 1, d.path()).unwrap();
    let done = AtomicBool::new(false);
    let sizes = thread::scope(|s| {
        let reader = s.spawn(|| {
            let mut sizes = BTreeSet::new();
            while !done.load(Ordering::Relaxed) {
                sizes.insert(published(d.path()).unwrap().size);
            }
            sizes
        });
        for size in (40..=1200).step_by(40) {
            export_size(&log, size, d.path()).unwrap();
        }
        done.store(true, Ordering::Relaxed);
        reader.join().unwrap()
    });
    assert!(sizes.len() > 3, "the reader only saw {sizes:?}");
}
