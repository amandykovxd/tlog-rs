//! Tests of the C2SP `tlog-tiles` layout.

use std::fs;

use tlog_rs::hash::{Hash, leaf_hash, node_hash};
use tlog_rs::storage::{FileStorage, MemoryStorage};
use tlog_rs::tiles::{MAX_BUNDLE_ENTRY_SIZE, Tile, TileKind};
use tlog_rs::tree::stored_hash_index;
use tlog_rs::{Error, Log};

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
