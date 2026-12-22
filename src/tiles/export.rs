//! Writing a log to a directory as tiles.

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{self, Read, Seek, Write};
use std::path::{Path, PathBuf};
use std::slice;

use super::{CHECKPOINT, Tile, TileReader, read_checkpoint};
use crate::Log;
use crate::checkpoint::{SignedCheckpoint, open_checkpoint};
use crate::error::{Error, Result};
use crate::fs_util::{at, lock_dir, replace_file, sync_dir};
use crate::note::{Note, Verifier};
use crate::storage::Storage;

/// Files that are written before the first of them is flushed, which can be
/// much faster than one by one (see [`write_new`]). They stay open meanwhile,
/// and that limits the number.
const BATCH: usize = if cfg!(test) { 2 } else { 64 };

/// What [`export`] did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Exported {
    /// Tiles and entry bundles that were written.
    pub written: u64,
    /// Outdated partial tiles and entry bundles that were deleted.
    pub deleted: u64,
}

/// A change that [`export`] is about to make, for tests that stop it there.
#[derive(Clone, Copy, Debug)]
enum Step {
    /// Write a temporary file.
    Write,
    /// Flush a temporary file.
    Flush,
    /// Rename a temporary file to this path.
    Rename,
    /// Flush the entries of a directory.
    SyncDir,
    /// Replace the checkpoint.
    Publish,
    /// Delete the partial versions of a complete tile.
    Delete,
}

type Hook<'a> = &'a mut dyn FnMut(Step, &Path) -> Result<()>;

/// Exports the tree that a checkpoint of `log` describes to the directory
/// `dir` in the C2SP `tlog-tiles` layout, and publishes the checkpoint there.
///
/// `note` is the signed checkpoint, which may carry cosignatures, and
/// `log_key` is the key that the log signed it with. The log may have grown
/// since.
///
/// ```
/// use tlog_rs::{Log, note::Signer, storage::MemoryStorage, tiles};
///
/// # let tmp = tempfile::tempdir()?;
/// # let dir = tmp.path().join("public");
/// let mut log = Log::new(MemoryStorage::new());
/// log.append_batch(&["a", "b", "c"])?;
///
/// let signer = Signer::generate("example.com/log")?;
/// let note = log.checkpoint("example.com/log")?.sign(&[&signer])?;
/// let exported = tiles::export(&log, &dir, &note, &signer.verifier())?;
/// assert_eq!(exported.written, 2); // tile/0/000.p/3 and tile/entries/000.p/3
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
///
/// # Repeated exports
///
/// If `dir` holds a checkpoint from an earlier export, only the tiles that
/// the tree has gained since are written. A file that exists is never
/// changed: finding one with other contents is an error, and so is a
/// published checkpoint that is larger than the new one, does not match the
/// log, or was signed with another key or for another origin.
///
/// If the published checkpoint already is this one, with the same or more
/// signatures, it is left alone.
///
/// The files that the published checkpoint covers are not read again, except
/// for those that the root hash is recomputed from. To repair a damaged
/// directory, delete `checkpoint` and export again: every file is then
/// compared with the log, and missing ones are written.
///
/// # Crashes and concurrent readers
///
/// `checkpoint` is replaced atomically, after every tile it needs has been
/// flushed to disk under its final name. So whenever an export stops, and
/// whenever someone reads the directory, the published checkpoint has all of
/// its tiles. The next export picks up what an interrupted one has left.
///
/// # Outdated partial tiles
///
/// Partial tiles are kept until the complete tile has been published and are
/// then deleted, as the spec permits. Someone who still uses an older
/// checkpoint reads the complete tile instead, like [`TileReader`] does.
/// A checkpoint that was signed but never exported gets no partial tiles.
///
/// # Errors
///
/// Fails with [`Error::EntryTooLargeForBundle`] if the tree contains an entry
/// that is too large for the format; the trees before that entry can still be
/// exported. When this function fails, the directory keeps the checkpoint it
/// had, or has the new one if only deleting outdated tiles failed.
pub fn export<S: Storage>(
    log: &Log<S>,
    dir: impl AsRef<Path>,
    note: &str,
    log_key: &Verifier,
) -> Result<Exported> {
    export_with(log, dir.as_ref(), note, log_key, &mut |_, _| Ok(()))
}

fn export_with<S: Storage>(
    log: &Log<S>,
    dir: &Path,
    note: &str,
    log_key: &Verifier,
    step: Hook,
) -> Result<Exported> {
    let new = open_checkpoint(note.as_bytes(), slice::from_ref(log_key), None)?;
    let size = new.checkpoint.size;
    if log.root_at(size)? != new.checkpoint.root {
        return Err(Error::Verification(format!(
            "the checkpoint is not the log's root at size {size}"
        )));
    }

    fs::create_dir_all(dir).map_err(at(dir))?;
    let mut lock = lock_dir(dir)?;
    let old = published(log, dir, &new, log_key)?;
    let old_size = old.as_ref().map_or(0, |old| old.checkpoint.size);

    let mut done = Exported::default();
    let mut batch = Vec::new();
    let mut dirs = BTreeSet::new();
    for tile in Tile::added(old_size, size) {
        let contents = log.tile(&tile)?;
        let path = dir.join(tile.path());
        let parents = path.ancestors().skip(1);
        dirs.extend(
            parents
                .take_while(|p| p.starts_with(dir))
                .map(Path::to_owned),
        );
        match fs::read(&path) {
            // Written by an export that did not get to its checkpoint.
            Ok(found) if found == contents => continue,
            Ok(_) => {
                return Err(Error::Verification(format!(
                    "{} exists, but is not this log's tile",
                    path.display()
                )));
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(at(&path)(e)),
        }
        let tmp = dir.join(format!("{}.tmp", tile.path()));
        step(Step::Write, &tmp)?;
        batch.push((write_new(&tmp, &contents).map_err(at(&tmp))?, tmp, path));
        done.written += 1;
        if batch.len() == BATCH {
            commit(&mut batch, step)?;
        }
    }
    commit(&mut batch, step)?;
    for dir in &dirs {
        step(Step::SyncDir, dir)?;
        sync_dir(dir).map_err(at(dir))?;
    }

    // Someone may have damaged the directory since the last export.
    TileReader::open(dir, &new.checkpoint).map_err(|e| {
        Error::Verification(format!(
            "{} is damaged ({e}); to repair it, delete its checkpoint and export again",
            dir.display()
        ))
    })?;
    if !old.is_some_and(|old| has_all_of(&old.note, &new.note)) {
        let path = dir.join(CHECKPOINT);
        step(Step::Publish, &path)?;
        replace_file(dir, CHECKPOINT, "checkpoint.tmp", note.as_bytes()).map_err(at(&path))?;
    }

    // An export can also be interrupted from here on. The lock file holds
    // the size of the last one that was not.
    let finished = read_size(&lock).min(old_size);
    for tile in Tile::added(finished, size).filter(Tile::is_complete) {
        let partial = dir.join(format!("{}.p", tile.path()));
        let files = match fs::read_dir(&partial) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            files => files.map_err(at(&partial))?,
        };
        done.deleted += files.count() as u64;
        step(Step::Delete, &partial)?;
        fs::remove_dir_all(&partial).map_err(at(&partial))?;
    }
    if finished != size {
        write_size(&mut lock, size)?;
    }
    Ok(done)
}

/// The checkpoint that `dir` already has, if `new` can take its place.
fn published<S: Storage>(
    log: &Log<S>,
    dir: &Path,
    new: &SignedCheckpoint,
    log_key: &Verifier,
) -> Result<Option<SignedCheckpoint>> {
    let Some(old) = read_checkpoint(dir)? else {
        return Ok(None);
    };
    let path = dir.join(CHECKPOINT);
    let path = path.display();
    let origin = &new.checkpoint.origin;
    let old = open_checkpoint(&old, slice::from_ref(log_key), Some(origin))
        .map_err(|e| Error::Verification(format!("{path} is not from this log: {e}")))?;
    let (old_size, new_size) = (old.checkpoint.size, new.checkpoint.size);
    if old_size > new_size {
        return Err(Error::OutOfRange(format!(
            "{path} already has size {old_size}, which is more than {new_size}"
        )));
    }
    if log.root_at(old_size)? != old.checkpoint.root {
        return Err(Error::Verification(format!(
            "{path} has another root than this log at size {old_size}: \
             one of them has been changed or replaced"
        )));
    }
    Ok(Some(old))
}

/// Whether `old` is the same note as `new`, with the same or more signatures.
fn has_all_of(old: &Note, new: &Note) -> bool {
    let signatures = |n: &Note| [&n.verified[..], &n.unverified[..]].concat();
    let old_signatures = signatures(old);
    old.text == new.text && signatures(new).iter().all(|s| old_signatures.contains(s))
}

/// Writes a new file and returns a handle to flush it with.
fn write_new(path: &Path, contents: &[u8]) -> io::Result<File> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut file = File::create(path)?;
    file.write_all(contents)?;
    if cfg!(target_os = "macos") {
        // Flushing a batch is many times faster here if its files have been
        // closed after writing. macOS keeps data that it failed to write, so
        // the flush tries again. Linux may drop it, and then only the original
        // handle is certain to report the error.
        drop(file);
        file = File::options().write(true).open(path)?;
    }
    Ok(file)
}

/// Flushes the files of a batch (open file, temporary path, final path) and
/// gives them their final names.
fn commit(batch: &mut Vec<(File, PathBuf, PathBuf)>, step: Hook) -> Result<()> {
    for (file, tmp, _) in &*batch {
        step(Step::Flush, tmp)?;
        file.sync_all().map_err(at(tmp))?;
    }
    for (file, tmp, path) in batch.drain(..) {
        drop(file);
        step(Step::Rename, &path)?;
        fs::rename(&tmp, &path).map_err(at(&path))?;
    }
    Ok(())
}

/// Reads the tree size that [`write_size`] has stored. Returns 0, which only
/// makes the export look for partial tiles everywhere, if there is none.
fn read_size(lock: &File) -> u64 {
    let mut size = String::new();
    match lock.take(20).read_to_string(&mut size) {
        Ok(_) => size.parse().unwrap_or(0),
        Err(_) => 0,
    }
}

fn write_size(lock: &mut File, size: u64) -> io::Result<()> {
    lock.set_len(0)?;
    lock.rewind()?;
    lock.write_all(size.to_string().as_bytes())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::mem;

    use tempfile::TempDir;

    use super::*;
    use crate::note::Signer;
    use crate::storage::MemoryStorage;

    const ORIGIN: &str = "example.com/tiles";

    fn signer() -> Signer {
        Signer::from_seed(ORIGIN, &[7; 32]).unwrap()
    }

    /// An export directory on a disk that can lose power.
    struct Disk {
        dir: TempDir,
        /// Temporary files that have not been flushed.
        unflushed: BTreeSet<PathBuf>,
        /// Files that got their final names, each with the directories above
        /// it that have not been flushed since.
        renamed: Vec<(PathBuf, BTreeSet<PathBuf>)>,
    }

    impl Disk {
        fn new() -> Disk {
            Disk {
                dir: tempfile::tempdir().unwrap(),
                unflushed: BTreeSet::new(),
                renamed: Vec::new(),
            }
        }

        /// Exports the first `size` entries of `log`, but stops before step
        /// number `stop`. Returns whether the export was complete by then.
        fn export(&mut self, log: &Log<MemoryStorage>, size: u64, stop: usize) -> bool {
            let dir = self.dir.path();
            let mut steps = 0;
            let mut hook = |step, path: &Path| {
                if steps == stop {
                    return Err(Error::Io(io::Error::other("stopped")));
                }
                steps += 1;
                let path = path.to_owned();
                match step {
                    Step::Write => drop(self.unflushed.insert(path)),
                    Step::Flush => assert!(self.unflushed.remove(&path)),
                    Step::Rename => {
                        assert!(!self.unflushed.contains(&tmp_name(&path)));
                        let parents = path.ancestors().skip(1);
                        let parents = parents.take_while(|p| p.starts_with(dir));
                        let parents = parents.map(Path::to_owned).collect();
                        self.renamed.push((path, parents));
                    }
                    Step::SyncDir => {
                        for (_, unflushed) in &mut self.renamed {
                            unflushed.remove(&path);
                        }
                    }
                    Step::Publish => {}
                    Step::Delete => {
                        self.unflushed.retain(|p| !p.starts_with(&path));
                        self.renamed.retain(|(p, _)| !p.starts_with(&path));
                    }
                }
                Ok(())
            };
            let mut checkpoint = log.checkpoint(ORIGIN).unwrap();
            checkpoint.size = size;
            checkpoint.root = log.root_at(size).unwrap();
            let signer = signer();
            let note = checkpoint.sign(&[&signer]).unwrap();
            export_with(log, dir, &note, &signer.verifier(), &mut hook).is_ok()
        }

        /// Undoes everything that a power failure may undo: contents that
        /// were not flushed are garbage, and a renamed file has its old name
        /// again unless all directories above it were flushed.
        fn lose_power(&mut self) {
            for path in mem::take(&mut self.unflushed) {
                fs::write(path, "garbage").unwrap();
            }
            for (path, unflushed) in mem::take(&mut self.renamed) {
                if !unflushed.is_empty() {
                    fs::rename(&path, tmp_name(&path)).unwrap();
                }
            }
        }

        /// The size of the published checkpoint, after checking that every
        /// tile of that size is there, including the partial ones.
        fn published(&self, log: &Log<MemoryStorage>) -> Option<u64> {
            let dir = self.dir.path();
            let note = read_checkpoint(dir).unwrap()?;
            let signed = open_checkpoint(&note, &[signer().verifier()], Some(ORIGIN)).unwrap();
            let size = signed.checkpoint.size;
            for tile in Tile::added(0, size) {
                let found = fs::read(dir.join(tile.path())).unwrap();
                assert!(found == log.tile(&tile).unwrap(), "{}", tile.path());
            }
            let reader = TileReader::open(dir, &signed.checkpoint).unwrap();
            assert_eq!(reader.verify().unwrap().entries, size);
            Some(size)
        }

        /// All files, by relative path, with their contents.
        fn files(&self) -> BTreeMap<PathBuf, Vec<u8>> {
            let mut files = BTreeMap::new();
            let mut dirs = vec![self.dir.path().to_owned()];
            while let Some(dir) = dirs.pop() {
                for entry in fs::read_dir(dir).unwrap() {
                    let path = entry.unwrap().path();
                    if path.is_dir() {
                        dirs.push(path);
                    } else {
                        let name = path.strip_prefix(&self.dir).unwrap().to_owned();
                        files.insert(name, fs::read(path).unwrap());
                    }
                }
            }
            files
        }
    }

    fn tmp_name(path: &Path) -> PathBuf {
        PathBuf::from(format!("{}.tmp", path.display()))
    }

    /// Whatever step an export stops at, the published checkpoint is the old
    /// or the new one and has all of its tiles, even after a power failure,
    /// and the next export gets to the same result as if nothing had
    /// happened.
    #[test]
    fn interrupted_at_any_step() {
        let mut log = Log::new(MemoryStorage::new());
        let entries: Vec<_> = (0..1300).map(|i| format!("entry {i}")).collect();
        log.append_batch(&entries).unwrap();
        for (old, new) in [(None, 300), (Some(300), 700)] {
            let start = || {
                let mut disk = Disk::new();
                if let Some(old) = old {
                    assert!(disk.export(&log, old, usize::MAX));
                }
                disk
            };
            let mut undisturbed = start();
            assert!(undisturbed.export(&log, new, usize::MAX));

            for stop in 0.. {
                let mut disk = start();
                let complete = disk.export(&log, new, stop);
                let size = disk.published(&log);
                assert!(size == old || size == Some(new), "{size:?} at {stop}");
                if stop % 2 == 0 {
                    // Only the process died, and the next export finds files
                    // that may not have been flushed. Then the power fails.
                    assert!(disk.export(&log, new, usize::MAX));
                    assert!(disk.files() == undisturbed.files(), "at {stop}");
                    disk.lose_power();
                    assert_eq!(disk.published(&log), Some(new), "at {stop}");
                } else {
                    // The power fails, and the log grows before the next one.
                    disk.lose_power();
                    assert_eq!(disk.published(&log), size, "at {stop}");
                    assert!(disk.export(&log, 1300, usize::MAX));
                    assert_eq!(disk.published(&log), Some(1300), "at {stop}");
                    let files = disk.files();
                    for path in files.keys() {
                        let dir = path.parent().unwrap().to_str().unwrap();
                        let complete = dir.strip_suffix(".p").map(Path::new);
                        let outdated = complete.is_some_and(|c| files.contains_key(c));
                        assert!(!outdated, "{} at {stop}", path.display());
                    }
                }
                if complete {
                    // 5 files to write, flush and rename, and 8 directories.
                    assert!(size == Some(new) && stop > 5 * 3 + 8);
                    break;
                }
            }
        }
    }
}
