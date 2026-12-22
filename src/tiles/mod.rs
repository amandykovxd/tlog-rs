//! The static layout of C2SP `tlog-tiles` (<https://c2sp.org/tlog-tiles>):
//! a log as a set of files that any web server can host and that existing
//! tile clients can read.
//!
//! | path                               | contents                              |
//! |------------------------------------|---------------------------------------|
//! | `checkpoint`                       | the signed checkpoint                 |
//! | `tile/<level>/<index>[.p/<width>]` | hash tile: up to 256 hashes           |
//! | `tile/entries/<index>[.p/<width>]` | entry bundle: up to 256 entries, each after its length as a big-endian `u16` |
//!
//! Hash tiles at level 0 hold leaf hashes, and each hash at level `L + 1`
//! is the root of a complete tile at level `L`. The index is written in
//! groups of three digits, all but the last after an `x`: tile 1234067 is
//! `x001/x234/067`. The last tile of a level can be *partial*: it holds
//! fewer than 256 items, and its path ends in `.p/<width>`.
//!
//! [`export`] writes a log to a directory in this layout, and [`TileReader`]
//! checks such a directory against a checkpoint.

mod export;
mod reader;

use std::iter;

pub use export::{Exported, export};
pub use reader::{TileReader, Verified, read_checkpoint};

use crate::Log;
use crate::error::{Error, Result};
use crate::hash::{Hash, leaf_hash, node_hash};
use crate::storage::Storage;
use crate::tree::stored_hash_index;

/// Number of hashes in a complete hash tile, and of entries in a complete
/// entry bundle.
pub const TILE_WIDTH: u64 = 256;

/// Largest entry that fits in an entry bundle, which stores lengths in 16
/// bits. Logs accept entries up to [`crate::MAX_ENTRY_SIZE`], but a tree
/// that contains one larger than this cannot be exported.
pub const MAX_BUNDLE_ENTRY_SIZE: usize = u16::MAX as usize;

/// Number of tile levels in a tree whose size fits in 64 bits.
const LEVELS: u8 = 8;

/// File name of the signed checkpoint.
const CHECKPOINT: &str = "checkpoint";

/// What a [`Tile`] holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TileKind {
    /// Log entries: an entry bundle.
    Entries,
    /// The tree's hashes at tile level `L`, which is level `8 * L` of the
    /// tree.
    Hashes(u8),
}

impl TileKind {
    /// How many items of this kind a tree of `size` entries has.
    fn items(self, size: u64) -> u64 {
        match self {
            TileKind::Entries => size,
            TileKind::Hashes(level) => size.checked_shr(8 * u32::from(level)).unwrap_or(0),
        }
    }

    /// How many tiles of this kind a tree of `size` entries has.
    fn tiles(self, size: u64) -> u64 {
        self.items(size).div_ceil(TILE_WIDTH)
    }
}

/// The address of a hash tile or an entry bundle.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Tile {
    kind: TileKind,
    index: u64,
    width: u16,
}

impl Tile {
    /// Tile number `index` of `kind` in a tree of `size` entries, or `None`
    /// if the tree has no such tile. It is partial if the tree ends in it.
    pub fn new(kind: TileKind, index: u64, size: u64) -> Option<Tile> {
        let start = index.checked_mul(TILE_WIDTH)?;
        let width = kind.items(size).checked_sub(start)?.min(TILE_WIDTH);
        (width > 0).then_some(Tile {
            kind,
            index,
            width: width as u16,
        })
    }

    /// The tiles that a tree of `new` entries has and a tree of `old`
    /// entries does not: what has to be published when a log grows from
    /// `old` to `new`. `added(0, size)` is every tile of a tree.
    pub fn added(old: u64, new: u64) -> impl Iterator<Item = Tile> {
        iter::once(TileKind::Entries)
            .chain((0..LEVELS).map(TileKind::Hashes))
            .flat_map(move |kind| {
                let from = kind.items(old);
                // The last tile of a level that has not grown is unchanged.
                let grown = from < kind.items(new);
                let end = if grown { kind.tiles(new) } else { 0 };
                (from / TILE_WIDTH..end).filter_map(move |index| Tile::new(kind, index, new))
            })
    }

    /// What the tile holds.
    pub fn kind(&self) -> TileKind {
        self.kind
    }

    /// Position of the tile among those of its kind.
    pub fn index(&self) -> u64 {
        self.index
    }

    /// Number of hashes or entries in the tile, 1 to 256.
    pub fn width(&self) -> usize {
        usize::from(self.width)
    }

    /// Whether the tile holds all 256 hashes or entries. It then never
    /// changes, however much the log grows.
    pub fn is_complete(&self) -> bool {
        u64::from(self.width) == TILE_WIDTH
    }

    /// Path of the tile below the log's URL prefix, such as
    /// `tile/0/x001/x234/067` or `tile/entries/003.p/12`.
    pub fn path(&self) -> String {
        let mut rest = self.index;
        let mut path = format!("{:03}", rest % 1000);
        while rest >= 1000 {
            rest /= 1000;
            path = format!("x{:03}/{path}", rest % 1000);
        }
        if !self.is_complete() {
            path = format!("{path}.p/{}", self.width);
        }
        match self.kind {
            TileKind::Entries => format!("tile/entries/{path}"),
            TileKind::Hashes(level) => format!("tile/{level}/{path}"),
        }
    }
}

impl<S: Storage> Log<S> {
    /// The contents of a C2SP `tlog-tiles` hash tile or entry bundle, which
    /// must be one of a tree that is not larger than the log.
    ///
    /// Published tiles are cached and never change, so this checks what it
    /// returns: every entry against its leaf hash, and a complete hash tile
    /// against the stored hash of the subtree it covers. A mismatch is
    /// reported as [`Error::Corrupt`], and an entry that is too large for a
    /// bundle as [`Error::EntryTooLargeForBundle`].
    pub fn tile(&self, tile: &Tile) -> Result<Vec<u8>> {
        let start = tile.index * TILE_WIDTH;
        let items = start..start + u64::from(tile.width);
        let mut out = Vec::new();
        match tile.kind {
            TileKind::Entries => {
                for index in items {
                    let entry = self.entry(index)?;
                    let size = entry.len();
                    let len = u16::try_from(size)
                        .map_err(|_| Error::EntryTooLargeForBundle { index, size })?;
                    if leaf_hash(&entry) != self.leaf_hash(index)? {
                        return Err(Error::Corrupt(format!(
                            "entry {index} does not match its stored hash"
                        )));
                    }
                    out.extend_from_slice(&len.to_be_bytes());
                    out.extend_from_slice(&entry);
                }
            }
            TileKind::Hashes(level) => {
                let level = 8 * u32::from(level);
                let stored = |level, n| self.storage().stored_hash(stored_hash_index(level, n));
                let hashes = items
                    .map(|n| stored(level, n))
                    .collect::<Result<Vec<_>>>()?;
                for h in &hashes {
                    out.extend_from_slice(h.as_bytes());
                }
                if tile.is_complete()
                    && subtree_hashes(hashes)[8][0] != stored(level + 8, tile.index)?
                {
                    return Err(Error::Corrupt(format!(
                        "the stored hashes in {} do not match the hash above them",
                        tile.path()
                    )));
                }
            }
        }
        Ok(out)
    }
}

/// The hashes of all complete subtrees over a tile's hashes, by height:
/// `[0]` is the tile itself and, if it is complete, `[8][0]` its root.
fn subtree_hashes(tile: Vec<Hash>) -> Vec<Vec<Hash>> {
    let mut levels = vec![tile];
    while let Some(below) = levels.last()
        && below.len() > 1
    {
        let pairs = below.as_chunks::<2>().0;
        levels.push(pairs.iter().map(|[l, r]| node_hash(l, r)).collect());
    }
    levels
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::TileKind::{Entries, Hashes};
    use super::*;

    #[test]
    fn paths() {
        let path = |kind, index, size| Tile::new(kind, index, size).unwrap().path();
        let complete = |kind, index| path(kind, index, u64::MAX);
        // The example in the spec, complete and partial.
        assert_eq!(complete(Hashes(0), 1_234_067), "tile/0/x001/x234/067");
        assert_eq!(
            path(Hashes(0), 1_234_067, 1_234_067 * 256 + 8),
            "tile/0/x001/x234/067.p/8"
        );
        // From the tests of Tessera's api/layout package.
        assert_eq!(complete(Hashes(0), 0), "tile/0/000");
        assert_eq!(path(Hashes(0), 0, 255), "tile/0/000.p/255");
        assert_eq!(complete(Hashes(1), 0), "tile/1/000");
        assert_eq!(path(Entries, 0, 8), "tile/entries/000.p/8");
        assert_eq!(
            path(Entries, 255, 255 * 256 + 253),
            "tile/entries/255.p/253"
        );
        assert_eq!(complete(Entries, 123_456_789), "tile/entries/x123/x456/789");
        // Around each additional group of digits.
        assert_eq!(complete(Hashes(0), 999), "tile/0/999");
        assert_eq!(complete(Hashes(0), 1000), "tile/0/x001/000");
        assert_eq!(complete(Hashes(0), 999_999), "tile/0/x999/999");
        assert_eq!(complete(Hashes(0), 1_000_000), "tile/0/x001/x000/000");
        // The last tiles of the largest tree.
        assert_eq!(
            complete(Entries, u64::MAX / 256),
            "tile/entries/x072/x057/x594/x037/x927/935.p/255"
        );
        assert_eq!(complete(Hashes(7), 0), "tile/7/000.p/255");
    }

    #[test]
    fn no_empty_or_missing_tiles() {
        assert_eq!(Tile::new(Hashes(0), 0, 0), None);
        assert_eq!(Tile::new(Hashes(0), 1, 256), None);
        assert_eq!(Tile::new(Hashes(1), 0, 255), None);
        assert_eq!(Tile::new(Hashes(8), 0, u64::MAX), None);
        assert_eq!(Tile::new(Hashes(255), 0, u64::MAX), None);
        assert_eq!(Tile::new(Entries, u64::MAX, u64::MAX), None);
        assert_eq!(Tile::added(0, 0).count(), 0);
    }

    /// The two trees that the spec lists the tiles of.
    #[test]
    fn tiles_of_the_trees_in_the_spec() {
        let count = |size, kind| {
            let tiles = Tile::added(0, size).filter(|t| t.kind() == kind);
            let (complete, partial): (Vec<_>, Vec<_>) = tiles.partition(Tile::is_complete);
            let widths: Vec<_> = partial.iter().map(Tile::width).collect();
            (complete.len(), widths)
        };
        assert_eq!(count(70_000, Hashes(0)), (273, vec![112]));
        assert_eq!(count(70_000, Entries), (273, vec![112]));
        assert_eq!(count(70_000, Hashes(1)), (1, vec![17]));
        assert_eq!(count(70_000, Hashes(2)), (0, vec![1]));
        assert_eq!(count(70_000, Hashes(3)), (0, vec![]));
        assert_eq!(count(256, Hashes(0)), (1, vec![]));
        assert_eq!(count(256, Hashes(1)), (0, vec![1]));
        assert_eq!(Tile::added(0, 256).count(), 3);
    }

    #[test]
    fn added_is_the_difference_between_two_trees() {
        let sizes = [
            0, 1, 2, 255, 256, 257, 300, 511, 512, 513, 65_535, 65_536, 65_537, 65_792, 70_000,
        ];
        let all = |size| Tile::added(0, size).collect::<HashSet<_>>();
        for (i, &old) in sizes.iter().enumerate() {
            for &new in &sizes[i..] {
                let added: Vec<_> = Tile::added(old, new).collect();
                let want: HashSet<_> = all(new).difference(&all(old)).copied().collect();
                assert_eq!(added.len(), want.len(), "{old} -> {new}");
                assert_eq!(HashSet::from_iter(added), want, "{old} -> {new}");
            }
        }
    }
}
