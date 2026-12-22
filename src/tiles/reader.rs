//! Checking a tile directory that nobody vouches for.

use std::cell::RefCell;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use super::{
    CHECKPOINT, LEVELS, MAX_BUNDLE_ENTRY_SIZE, TILE_WIDTH, Tile, TileKind, subtree_hashes,
};
use crate::checkpoint::Checkpoint;
use crate::error::{Error, Result};
use crate::hash::{HASH_SIZE, Hash, leaf_hash};
use crate::proof::InclusionProof;
use crate::tree::{HashReader, inclusion_path, root_hash, split_stored_hash_index};

/// Checkpoint files larger than this are not read. A checkpoint with the
/// maximum of 100 signatures is well below it.
const MAX_CHECKPOINT_SIZE: usize = 1 << 20;

/// Reads the signed checkpoint of a tile directory, or returns `None` if it
/// has none.
///
/// Nothing is verified here: pass the result to
/// [`crate::checkpoint::open_checkpoint`] or
/// [`crate::policy::Policy::open_checkpoint`].
pub fn read_checkpoint(dir: impl AsRef<Path>) -> Result<Option<Vec<u8>>> {
    read_file(&dir.as_ref().join(CHECKPOINT), MAX_CHECKPOINT_SIZE)
}

/// Reads a tile directory and checks it against a checkpoint.
///
/// Only the checkpoint is trusted, so verify its signatures first. The
/// directory can come from anywhere: everything that is returned has been
/// checked against the checkpoint's root hash, and no file is read further
/// than a valid one can be long.
///
/// If a partial tile is gone, the complete tile is read instead, because
/// logs may delete a partial tile once the complete one exists. Files that
/// the checkpoint does not need are ignored.
#[derive(Debug)]
pub struct TileReader {
    tiles: HashTiles,
    root: Hash,
}

/// What [`TileReader::verify`] has checked.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Verified {
    /// Entries, each with an inclusion proof.
    pub entries: u64,
    /// Entry bundles.
    pub bundles: u64,
    /// Hash tiles.
    pub hash_tiles: u64,
}

impl TileReader {
    /// Opens the tiles in `dir` as the tree that `checkpoint` describes.
    ///
    /// Recomputes the root hash from the last tile of each level and fails
    /// with [`Error::Verification`] if it is not the checkpoint's.
    pub fn open(dir: impl Into<PathBuf>, checkpoint: &Checkpoint) -> Result<TileReader> {
        let size = checkpoint.size;
        if size > i64::MAX as u64 {
            // Positions of stored hashes would not fit in 64 bits.
            return Err(Error::OutOfRange(format!("tree size {size} is too large")));
        }
        let tiles = HashTiles {
            dir: dir.into(),
            size,
            cache: RefCell::default(),
        };
        let root = root_hash(&tiles, size)?;
        if root != checkpoint.root {
            return Err(Error::Verification(format!(
                "the tiles yield root {root}, expected {}",
                checkpoint.root
            )));
        }
        Ok(TileReader { tiles, root })
    }

    /// Number of entries in the tree.
    pub fn size(&self) -> u64 {
        self.tiles.size
    }

    /// Builds the inclusion proof for entry `index` from hash tiles alone
    /// and checks it against the root.
    pub fn inclusion_proof(&self, index: u64) -> Result<InclusionProof> {
        self.check_index(index)?;
        let leaf = self.tiles.hash(0, index)?;
        self.prove(index, &leaf)
    }

    /// Reads entry `index` from its bundle and checks that it is included
    /// in the tree.
    pub fn entry(&self, index: u64) -> Result<Vec<u8>> {
        self.check_index(index)?;
        let mut bundle = self.bundle(index / TILE_WIDTH)?;
        let entry = bundle.swap_remove((index % TILE_WIDTH) as usize);
        self.check_entry(index, &entry)?;
        Ok(entry)
    }

    /// Checks every file that the checkpoint needs: each hash tile against
    /// the tile above it, each entry against its leaf hash, and an inclusion
    /// proof for each entry against the root.
    pub fn verify(&self) -> Result<Verified> {
        let mut done = Verified::default();
        // From the top down, so that every tile is compared with a hash that
        // has been checked itself, and an error names the file at fault.
        // Partial tiles are all part of the root that `open` has checked.
        for level in (0..LEVELS).rev() {
            for index in 0..TileKind::Hashes(level).tiles(self.size()) {
                self.tiles.check_complete(level, index)?;
                done.hash_tiles += 1;
            }
        }
        for index in 0..TileKind::Entries.tiles(self.size()) {
            for (i, entry) in (index * TILE_WIDTH..).zip(self.bundle(index)?) {
                self.check_entry(i, &entry)?;
                done.entries += 1;
            }
            done.bundles += 1;
        }
        Ok(done)
    }

    fn check_index(&self, index: u64) -> Result<()> {
        if index >= self.size() {
            return Err(Error::OutOfRange(format!(
                "entry {index} is not in a tree of size {}",
                self.size()
            )));
        }
        Ok(())
    }

    /// The entries of bundle `index` that are in the tree, not checked.
    fn bundle(&self, index: u64) -> Result<Vec<Vec<u8>>> {
        let (tile, found, bytes) = self.tiles.read(TileKind::Entries, index)?;
        let mut entries = split_bundle(&bytes, found.width()).ok_or_else(|| {
            let width = found.width();
            Error::Malformed(format!("{} is not {width} entries", found.path()))
        })?;
        entries.truncate(tile.width());
        Ok(entries)
    }

    fn check_entry(&self, index: u64, entry: &[u8]) -> Result<()> {
        let leaf = leaf_hash(entry);
        if leaf != self.tiles.hash(0, index)? {
            return Err(Error::Verification(format!(
                "entry {index} does not match its hash in the tiles"
            )));
        }
        self.prove(index, &leaf).map(|_| ())
    }

    fn prove(&self, index: u64, leaf: &Hash) -> Result<InclusionProof> {
        let proof = InclusionProof {
            index,
            size: self.size(),
            hashes: inclusion_path(&self.tiles, index, self.size())?,
        };
        proof.verify(leaf, &self.root)?;
        Ok(proof)
    }
}

/// The hash tiles in a directory, as a source of (unchecked) tree hashes.
#[derive(Debug)]
struct HashTiles {
    dir: PathBuf,
    size: u64,
    /// For each level its last tile, which most proofs need, and the one
    /// read most recently of the others, as neighbouring entries share it.
    cache: RefCell<[[Option<CachedTile>; 2]; LEVELS as usize]>,
}

#[derive(Debug)]
struct CachedTile {
    index: u64,
    /// See [`subtree_hashes`].
    hashes: Vec<Vec<Hash>>,
}

impl HashTiles {
    /// The hash of complete subtree `n` at `level` of the tree.
    fn hash(&self, level: u32, n: u64) -> Result<Hash> {
        // The subtree's leaves in its tile are 2^height hashes.
        let height = level % 8;
        let index = n >> (8 - height);
        let position = n % (TILE_WIDTH >> height);
        self.in_tile((level / 8) as u8, index, height, position as usize)
    }

    /// The hash of the subtree of 2^`height` hashes at `position` (counted
    /// in such subtrees) of a tile.
    fn in_tile(&self, level: u8, index: u64, height: u32, position: usize) -> Result<Hash> {
        let mut cache = self.cache.borrow_mut();
        let is_last = index + 1 == TileKind::Hashes(level).tiles(self.size);
        let slot = &mut cache[usize::from(level)][usize::from(is_last)];
        let tile = match slot {
            Some(tile) if tile.index == index => tile,
            _ => slot.insert(self.load(level, index)?),
        };
        let hashes = tile.hashes.get(height as usize);
        hashes
            .and_then(|h| h.get(position))
            .copied()
            .ok_or_else(|| Error::OutOfRange(format!("no such hash in tile {index}")))
    }

    fn load(&self, level: u8, index: u64) -> Result<CachedTile> {
        let (tile, found, bytes) = self.read(TileKind::Hashes(level), index)?;
        if bytes.len() != found.width() * HASH_SIZE {
            return Err(Error::Malformed(format!(
                "{} is {} bytes long, not {}",
                found.path(),
                bytes.len(),
                found.width() * HASH_SIZE
            )));
        }
        let hashes = bytes.as_chunks::<HASH_SIZE>().0;
        let hashes = hashes[..tile.width()].iter().map(|h| Hash(*h)).collect();
        Ok(CachedTile {
            index,
            hashes: subtree_hashes(hashes),
        })
    }

    /// Checks tile `index` of `level` against its hash in the tile above.
    /// Does nothing for a partial tile, which has none.
    fn check_complete(&self, level: u8, index: u64) -> Result<()> {
        let tile = self.tile(TileKind::Hashes(level), index)?;
        if tile.is_complete()
            && self.in_tile(level, index, 8, 0)? != self.hash(8 * (u32::from(level) + 1), index)?
        {
            return Err(Error::Verification(format!(
                "{} does not match its hash in the tile above it",
                tile.path()
            )));
        }
        Ok(())
    }

    fn tile(&self, kind: TileKind, index: u64) -> Result<Tile> {
        Tile::new(kind, index, self.size).ok_or_else(|| {
            let size = self.size;
            Error::OutOfRange(format!("a tree of size {size} has no tile {index}"))
        })
    }

    /// Reads tile `index` of `kind`, or the complete tile in its place if it
    /// is partial and gone. Returns the tile that the tree needs, the tile
    /// that was found, and the contents of the latter.
    fn read(&self, kind: TileKind, index: u64) -> Result<(Tile, Tile, Vec<u8>)> {
        let tile = self.tile(kind, index)?;
        let complete = Tile {
            width: TILE_WIDTH as u16,
            ..tile
        };
        let max_item = match kind {
            TileKind::Entries => 2 + MAX_BUNDLE_ENTRY_SIZE,
            TileKind::Hashes(_) => HASH_SIZE,
        };
        for found in [tile, complete] {
            let path = self.dir.join(found.path());
            if let Some(bytes) = read_file(&path, found.width() * max_item)? {
                return Ok((tile, found, bytes));
            }
        }
        Err(Error::Verification(format!("{} is missing", tile.path())))
    }
}

impl HashReader for HashTiles {
    fn stored_hash(&self, index: u64) -> Result<Hash> {
        let (level, n) = split_stored_hash_index(index);
        self.hash(level, n)
    }
}

/// Splits an entry bundle that must hold exactly `width` entries.
fn split_bundle(mut bytes: &[u8], width: usize) -> Option<Vec<Vec<u8>>> {
    let mut entries = Vec::with_capacity(width);
    for _ in 0..width {
        let (len, rest) = bytes.split_first_chunk::<2>()?;
        let (entry, rest) = rest.split_at_checked(u16::from_be_bytes(*len).into())?;
        entries.push(entry.to_vec());
        bytes = rest;
    }
    bytes.is_empty().then_some(entries)
}

/// Reads a file that may be at most `max` bytes long. Returns `None` if it
/// does not exist.
fn read_file(path: &Path, max: usize) -> Result<Option<Vec<u8>>> {
    let mut bytes = Vec::new();
    let read = fs::metadata(path).and_then(|meta| {
        // Opening a named pipe would block, and a device may never end.
        if !meta.is_file() {
            return Err(io::Error::other("not a regular file"));
        }
        File::open(path)?
            .take(max as u64 + 1)
            .read_to_end(&mut bytes)
    });
    match read {
        Ok(n) if n <= max => Ok(Some(bytes)),
        Ok(_) => Err(Error::Malformed(format!(
            "{} is longer than {max} bytes",
            path.display()
        ))),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => {
            let e = io::Error::new(e.kind(), format!("{}: {e}", path.display()));
            Err(e.into())
        }
    }
}
