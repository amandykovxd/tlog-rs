//! File system helpers shared by the file storage and the tile exporter.

use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{self, Write};
use std::path::Path;

use crate::error::{Error, Result};

const LOCK: &str = "LOCK";

/// Takes the exclusive advisory lock on `dir` (a file named `LOCK`). It is
/// held until the returned file is dropped or the process ends.
pub(crate) fn lock_dir(dir: &Path) -> Result<File> {
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(dir.join(LOCK))?;
    match lock.try_lock() {
        Ok(()) => Ok(lock),
        Err(TryLockError::WouldBlock) => Err(Error::Locked(dir.display().to_string())),
        Err(TryLockError::Error(e)) => Err(e.into()),
    }
}

/// Adds the path to an I/O error, for use with `map_err`.
pub(crate) fn at(path: &Path) -> impl Fn(io::Error) -> Error {
    move |e| io::Error::new(e.kind(), format!("{}: {e}", path.display())).into()
}

/// Atomically and durably replaces `dir/name`: writes `dir/tmp`, flushes
/// it, renames it over `name` and flushes the directory.
pub(crate) fn replace_file(dir: &Path, name: &str, tmp: &str, contents: &[u8]) -> io::Result<()> {
    let tmp = dir.join(tmp);
    {
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp)?;
        f.write_all(contents)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, dir.join(name))?;
    sync_dir(dir)
}

#[cfg(unix)]
pub(crate) fn sync_dir(dir: &Path) -> io::Result<()> {
    File::open(dir)?.sync_all()
}

#[cfg(not(unix))]
pub(crate) fn sync_dir(_dir: &Path) -> io::Result<()> {
    // Directories cannot be opened for flushing on Windows; NTFS journals
    // the rename itself. This path is untested.
    Ok(())
}
