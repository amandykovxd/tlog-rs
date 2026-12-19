//! Crash-safe, file-backed storage.
//!
//! # Layout of a log directory
//!
//! | file          | contents                                                     |
//! |---------------|--------------------------------------------------------------|
//! | `entries.dat` | magic `TLOGENT1`, then records `len:u32be crc32:u32be data`  |
//! | `index.dat`   | magic `TLOGIDX1`, then one 16-byte slot per entry            |
//! | `hashes.dat`  | magic `TLOGHSH1`, then 32-byte stored hashes (append order)  |
//! | `HEAD`        | commit record: `tlog-rs head v1\n<size>\n<root hex>\n`         |
//! | `LOCK`        | exclusive advisory lock held while the log is open           |
//!
//! Index slot `i` is `offset:u64be len:u32be crc32:u32be`: where record `i`
//! starts in `entries.dat`, its data length, and a CRC-32 of
//! `i:u64be offset:u64be len:u32be`. Including `i` means a slot copied to
//! the wrong position fails its check.
//!
//! # Commit protocol
//!
//! An append is written in this order, with a full flush (`File::sync_all`,
//! which is `fsync` on Linux and `fcntl(F_FULLFSYNC)` on macOS) after each
//! step:
//!
//! 1. append the entry records to `entries.dat`;
//! 2. append their slots to `index.dat`;
//! 3. append the new stored hashes to `hashes.dat`;
//! 4. write `HEAD.tmp`, flush it, `rename` it over `HEAD`, flush the
//!    directory.
//!
//! `HEAD` is the single source of truth for the committed size. Data past
//! the committed size in the `.dat` files belongs to an append that never
//! committed (it may be torn, zero-filled or complete) and is truncated
//! away on open. Missing or corrupted data *below* the committed size in
//! `entries.dat` or `hashes.dat` is never repaired: it is reported as
//! [`Error::Corrupt`].
//!
//! # Opening
//!
//! `index.dat` is derived from `entries.dat` and is treated as a cache:
//! it is never trusted without a check, and it is rebuilt rather than
//! reported as corrupt. On open the last committed slot is checked against
//! the record it points to (slot CRC, record length, record CRC). If that
//! passes, open does not read the rest of `entries.dat`. If the index is
//! missing (a log created before it existed), has a bad header, has fewer
//! slots than `HEAD` says, or its last slot fails the check, the missing
//! slots are rebuilt by scanning `entries.dat`, which checks the CRC of
//! every record it reads. [`FileStorage::recovery`] reports what was
//! rebuilt or discarded.
//!
//! Every read of an entry checks its slot CRC, that the slot and the
//! record agree on the length, and the record CRC, so a damaged slot below
//! the last one is reported as [`Error::Corrupt`] instead of returning the
//! wrong bytes; removing `index.dat` and reopening rebuilds it.
//!
//! The committed root hash in `HEAD` is recomputed from `hashes.dat` on
//! every open. [`crate::Log::verify_storage`] (`tlog check`) reads every
//! entry, so it checks every slot and record CRC, and recomputes every
//! hash from the entries.

use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{self, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use crate::MAX_ENTRY_SIZE;
use crate::error::{Error, Result};
use crate::hash::{HASH_SIZE, Hash};
use crate::storage::Storage;
use crate::tree::{HashReader, root_hash, stored_hash_count};

const ENTRIES: &str = "entries.dat";
const HASHES: &str = "hashes.dat";
const INDEX: &str = "index.dat";
const INDEX_TMP: &str = "index.dat.tmp";
const HEAD: &str = "HEAD";
const HEAD_TMP: &str = "HEAD.tmp";
const LOCK: &str = "LOCK";
const ENTRIES_MAGIC: &[u8; 8] = b"TLOGENT1";
const HASHES_MAGIC: &[u8; 8] = b"TLOGHSH1";
const INDEX_MAGIC: &[u8; 8] = b"TLOGIDX1";
const MAGIC_LEN: u64 = 8;
const RECORD_HEADER: u64 = 8;
/// One `index.dat` slot: `offset:u64be len:u32be crc32:u32be`.
const SLOT: u64 = 16;
const HEAD_HEADER: &str = "tlog-rs head v1";

/// What [`FileStorage::open`] had to discard to get back to the last
/// committed state.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Recovery {
    /// Bytes of uncommitted records truncated from `entries.dat`.
    pub discarded_entry_bytes: u64,
    /// Bytes of uncommitted hashes truncated from `hashes.dat`.
    pub discarded_hash_bytes: u64,
    /// Bytes of uncommitted or unusable slots truncated from `index.dat`.
    pub discarded_index_bytes: u64,
    /// Number of `index.dat` slots rebuilt by scanning `entries.dat`
    /// (because the index was missing, as in logs created before it
    /// existed, or short, or failed its check).
    pub rebuilt_index_slots: u64,
    /// Whether a stale `HEAD.tmp` from an interrupted commit was removed.
    pub removed_stale_head: bool,
}

impl Recovery {
    /// True if nothing had to be discarded.
    pub fn is_clean(&self) -> bool {
        *self == Recovery::default()
    }
}

/// File-backed storage. See the module documentation for the format and
/// the commit protocol.
#[derive(Debug)]
pub struct FileStorage {
    dir: PathBuf,
    _lock: File,
    entries: File,
    hashes: File,
    index: File,
    entries_end: u64,
    size: u64,
    /// Set after a failed append: the on-disk state past the committed size
    /// is unknown, so refuse further writes until the log is reopened.
    poisoned: bool,
    recovery: Recovery,
}

fn corrupt(msg: impl Into<String>) -> Error {
    Error::Corrupt(msg.into())
}

impl FileStorage {
    /// Initialises a new, empty log in `dir` (created if missing) and opens
    /// it. Fails if `dir` already contains a log.
    pub fn create(dir: impl AsRef<Path>) -> Result<FileStorage> {
        let dir = dir.as_ref();
        fs::create_dir_all(dir)?;
        let lock = lock_dir(dir)?;
        if [HEAD, ENTRIES, HASHES, INDEX]
            .iter()
            .any(|name| dir.join(name).exists())
        {
            return Err(Error::Io(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("{} already contains a log", dir.display()),
            )));
        }
        for (name, magic) in [
            (ENTRIES, ENTRIES_MAGIC),
            (HASHES, HASHES_MAGIC),
            (INDEX, INDEX_MAGIC),
        ] {
            let mut f = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(dir.join(name))?;
            f.write_all(magic)?;
            f.sync_all()?;
        }
        write_head(dir, 0, &Hash::EMPTY)?;
        Self::open_locked(dir, lock)
    }

    /// Opens an existing log, discarding any uncommitted tail left by a
    /// crash. See [`FileStorage::recovery`] for what was discarded.
    pub fn open(dir: impl AsRef<Path>) -> Result<FileStorage> {
        let dir = dir.as_ref();
        let lock = lock_dir(dir)?;
        Self::open_locked(dir, lock)
    }

    fn open_locked(dir: &Path, lock: File) -> Result<FileStorage> {
        let mut recovery = Recovery::default();
        match fs::remove_file(dir.join(HEAD_TMP)) {
            Ok(()) => recovery.removed_stale_head = true,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
        let (size, root) = read_head(dir)?;

        let entries = OpenOptions::new()
            .read(true)
            .write(true)
            .open(dir.join(ENTRIES))?;
        check_magic(&entries, ENTRIES_MAGIC, ENTRIES)?;
        let (index, entries_end) = open_index(dir, &entries, size, &mut recovery)?;
        let file_len = entries.metadata()?.len();
        if file_len > entries_end {
            recovery.discarded_entry_bytes = file_len - entries_end;
            entries.set_len(entries_end)?;
            entries.sync_all()?;
        }

        let hashes = OpenOptions::new()
            .read(true)
            .write(true)
            .open(dir.join(HASHES))?;
        check_magic(&hashes, HASHES_MAGIC, HASHES)?;
        let want = MAGIC_LEN + stored_hash_count(size) * HASH_SIZE as u64;
        let have = hashes.metadata()?.len();
        if have < want {
            return Err(corrupt(format!(
                "{HASHES} is {have} bytes, but {size} committed entries need {want}"
            )));
        }
        if have > want {
            recovery.discarded_hash_bytes = have - want;
            hashes.set_len(want)?;
            hashes.sync_all()?;
        }

        let s = FileStorage {
            dir: dir.to_owned(),
            _lock: lock,
            entries,
            hashes,
            index,
            entries_end,
            size,
            poisoned: false,
            recovery,
        };
        let computed = root_hash(&s, size)?;
        if computed != root {
            return Err(corrupt(format!(
                "root recomputed from {HASHES} ({computed}) does not match {HEAD} ({root})"
            )));
        }
        Ok(s)
    }

    /// What had to be discarded when this log was opened.
    pub fn recovery(&self) -> &Recovery {
        &self.recovery
    }

    /// The log directory.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn try_append(&mut self, entries: &[&[u8]], hashes: &[Hash], root: Hash) -> Result<()> {
        // 1. Entries.
        let total: usize = entries
            .iter()
            .map(|e| e.len() + RECORD_HEADER as usize)
            .sum();
        let mut buf = Vec::with_capacity(total);
        let mut slots = Vec::with_capacity(entries.len() * SLOT as usize);
        let mut off = self.entries_end;
        for (i, e) in (self.size..).zip(entries) {
            let len = u32::try_from(e.len()).map_err(|_| Error::EntryTooLarge {
                size: e.len(),
                limit: MAX_ENTRY_SIZE,
            })?;
            slots.extend_from_slice(&encode_slot(i, off, len));
            buf.extend_from_slice(&len.to_be_bytes());
            buf.extend_from_slice(&crc32fast::hash(e).to_be_bytes());
            buf.extend_from_slice(e);
            off += RECORD_HEADER + e.len() as u64;
        }
        write_all_at(&self.entries, &buf, self.entries_end)?;
        self.entries.sync_all()?;

        // 2. Index slots.
        write_all_at(&self.index, &slots, slot_offset(self.size))?;
        self.index.sync_all()?;

        // 3. Stored hashes.
        let mut hbuf = Vec::with_capacity(hashes.len() * HASH_SIZE);
        for h in hashes {
            hbuf.extend_from_slice(h.as_bytes());
        }
        let hoff = MAGIC_LEN + stored_hash_count(self.size) * HASH_SIZE as u64;
        write_all_at(&self.hashes, &hbuf, hoff)?;
        self.hashes.sync_all()?;

        // 4. Commit.
        let new_size = self.size + entries.len() as u64;
        write_head(&self.dir, new_size, &root)?;

        self.entries_end = off;
        self.size = new_size;
        Ok(())
    }
}

impl HashReader for FileStorage {
    fn stored_hash(&self, index: u64) -> Result<Hash> {
        if index >= stored_hash_count(self.size) {
            return Err(Error::OutOfRange(format!("stored hash {index}")));
        }
        let mut b = [0u8; HASH_SIZE];
        read_exact_at(&self.hashes, &mut b, MAGIC_LEN + index * HASH_SIZE as u64)?;
        Ok(Hash(b))
    }
}

impl Storage for FileStorage {
    fn len(&self) -> u64 {
        self.size
    }

    fn entry(&self, index: u64) -> Result<Vec<u8>> {
        if index >= self.size {
            return Err(Error::OutOfRange(format!("entry {index}")));
        }
        let (off, len) = read_slot(&self.index, index)?
            .filter(|&(off, len)| off + RECORD_HEADER + u64::from(len) <= self.entries_end)
            .ok_or_else(|| {
                corrupt(format!(
                    "{INDEX}: slot {index} is damaged; \
                     remove {INDEX} and reopen the log to rebuild it"
                ))
            })?;
        let mut rec = vec![0u8; (RECORD_HEADER + u64::from(len)) as usize];
        read_exact_at(&self.entries, &mut rec, off)?;
        let (hdr, data) = rec.split_at(RECORD_HEADER as usize);
        let (rlen, crc) = parse_record_header(hdr.try_into().expect("header size"));
        if rlen != len {
            return Err(corrupt(format!(
                "entry {index}: {INDEX} says {len} bytes, {ENTRIES} says {rlen}"
            )));
        }
        if crc32fast::hash(data) != crc {
            return Err(corrupt(format!("entry {index}: CRC mismatch")));
        }
        rec.drain(..RECORD_HEADER as usize);
        Ok(rec)
    }

    fn append(&mut self, entries: &[&[u8]], hashes: &[Hash], root: Hash) -> Result<()> {
        if self.poisoned {
            return Err(Error::Io(io::Error::other(
                "an earlier append failed; reopen the log to recover",
            )));
        }
        if entries.is_empty() {
            return Ok(());
        }
        let r = self.try_append(entries, hashes, root);
        if r.is_err() {
            self.poisoned = true;
        }
        r
    }
}

fn lock_dir(dir: &Path) -> Result<File> {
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

fn parse_record_header(h: &[u8; RECORD_HEADER as usize]) -> (u32, u32) {
    (
        u32::from_be_bytes([h[0], h[1], h[2], h[3]]),
        u32::from_be_bytes([h[4], h[5], h[6], h[7]]),
    )
}

fn check_magic(f: &File, magic: &[u8; 8], name: &str) -> Result<()> {
    let mut m = [0u8; 8];
    read_exact_at(f, &mut m, 0).map_err(|_| corrupt(format!("{name}: missing header")))?;
    if &m != magic {
        return Err(corrupt(format!("{name}: bad magic")));
    }
    Ok(())
}

fn slot_offset(index: u64) -> u64 {
    MAGIC_LEN + index * SLOT
}

fn slot_crc(index: u64, off: u64, len: u32) -> u32 {
    let mut h = crc32fast::Hasher::new();
    h.update(&index.to_be_bytes());
    h.update(&off.to_be_bytes());
    h.update(&len.to_be_bytes());
    h.finalize()
}

fn encode_slot(index: u64, off: u64, len: u32) -> [u8; SLOT as usize] {
    let mut b = [0u8; SLOT as usize];
    b[..8].copy_from_slice(&off.to_be_bytes());
    b[8..12].copy_from_slice(&len.to_be_bytes());
    b[12..].copy_from_slice(&slot_crc(index, off, len).to_be_bytes());
    b
}

/// Reads index slot `index`. Returns `None` if the slot fails its CRC or
/// describes an impossible record; the caller must not use it then.
fn read_slot(f: &File, index: u64) -> Result<Option<(u64, u32)>> {
    let mut b = [0u8; SLOT as usize];
    match read_exact_at(f, &mut b, slot_offset(index)) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e.into()),
    }
    let off = u64::from_be_bytes(b[..8].try_into().expect("8 bytes"));
    let len = u32::from_be_bytes(b[8..12].try_into().expect("4 bytes"));
    let crc = u32::from_be_bytes(b[12..].try_into().expect("4 bytes"));
    if crc != slot_crc(index, off, len) || off < MAGIC_LEN || len as usize > MAX_ENTRY_SIZE {
        return Ok(None);
    }
    Ok(Some((off, len)))
}

/// Checks index slot `index` against `entries.dat`: the slot's own CRC,
/// then the record it points to (length and CRC). Returns the offset just
/// past that record, or `None` if anything disagrees.
fn check_slot(index_file: &File, entries: &File, index: u64) -> Result<Option<u64>> {
    let Some((off, len)) = read_slot(index_file, index)? else {
        return Ok(None);
    };
    let end = off + RECORD_HEADER + u64::from(len);
    if end > entries.metadata()?.len() {
        return Ok(None);
    }
    let mut rec = vec![0u8; (end - off) as usize];
    read_exact_at(entries, &mut rec, off)?;
    let (hdr, data) = rec.split_at(RECORD_HEADER as usize);
    let (rlen, crc) = parse_record_header(hdr.try_into().expect("header size"));
    if rlen != len || crc32fast::hash(data) != crc {
        return Ok(None);
    }
    Ok(Some(end))
}

/// Opens `index.dat` and makes it describe exactly the `size` committed
/// records. Returns it with the offset just past the last committed record.
///
/// The index is a cache of `entries.dat` and is never trusted blindly. The
/// last committed slot is checked against the record it points to; if it
/// passes, the slots before it are taken as written (each is still checked
/// against its record when read). Slots past `size` are truncated. If the
/// index is missing, has a bad header, is short, or its last slot fails the
/// check, the missing slots are rebuilt by scanning `entries.dat` (which
/// checks every scanned record's CRC).
fn open_index(dir: &Path, entries: &File, size: u64, rec: &mut Recovery) -> Result<(File, u64)> {
    let path = dir.join(INDEX);
    let existing = match OpenOptions::new().read(true).write(true).open(&path) {
        Ok(f) => Some(f),
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => return Err(e.into()),
    };
    let existing_len = match &existing {
        Some(f) => f.metadata()?.len(),
        None => 0,
    };
    let mut index = existing.filter(|f| check_magic(f, INDEX_MAGIC, INDEX).is_ok());

    // How many leading slots can be kept, and where the next record starts.
    // A file whose last slot fails the check is not reused at all.
    let (keep, start) = match &index {
        None => (0, MAGIC_LEN),
        Some(f) => {
            let have = f.metadata()?.len().saturating_sub(MAGIC_LEN) / SLOT;
            match have.min(size) {
                0 => (0, MAGIC_LEN),
                n => match check_slot(f, entries, n - 1)? {
                    Some(end) => (n, end),
                    None => {
                        index = None;
                        (0, MAGIC_LEN)
                    }
                },
            }
        }
    };

    let (slots, end) = scan_entries(entries, keep, size, start)?;
    rec.rebuilt_index_slots = size - keep;

    let index = match index {
        Some(f) => {
            let have = f.metadata()?.len();
            let want = slot_offset(keep);
            if have > want {
                // Anything past `keep` is either uncommitted or replaced
                // below.
                rec.discarded_index_bytes = have - want;
                f.set_len(want)?;
            }
            if !slots.is_empty() {
                write_all_at(&f, &slots, want)?;
            }
            if have != want || !slots.is_empty() {
                f.sync_all()?;
            }
            f
        }
        None => {
            // Nothing usable: write a fresh index next to the old one and
            // swap it in, so a crash here leaves either file whole.
            rec.discarded_index_bytes = existing_len;
            let tmp = dir.join(INDEX_TMP);
            {
                let mut f = OpenOptions::new()
                    .write(true)
                    .create(true)
                    .truncate(true)
                    .open(&tmp)?;
                f.write_all(INDEX_MAGIC)?;
                f.write_all(&slots)?;
                f.sync_all()?;
            }
            fs::rename(&tmp, &path)?;
            sync_dir(dir)?;
            OpenOptions::new().read(true).write(true).open(&path)?
        }
    };
    Ok((index, end))
}

/// Reads and checks records `first..size`, the first of which starts at
/// `start`. Returns their encoded index slots and the offset just past the
/// last one.
fn scan_entries(f: &File, first: u64, size: u64, start: u64) -> Result<(Vec<u8>, u64)> {
    let mut slots = Vec::new();
    if first == size {
        return Ok((slots, start));
    }
    let mut r = BufReader::with_capacity(1 << 20, f);
    r.seek(SeekFrom::Start(start))?;
    let mut off = start;
    let mut data = Vec::new();
    for i in first..size {
        let mut hdr = [0u8; RECORD_HEADER as usize];
        r.read_exact(&mut hdr).map_err(|e| {
            if e.kind() == io::ErrorKind::UnexpectedEof {
                corrupt(format!("{ENTRIES}: committed entry {i} is missing"))
            } else {
                e.into()
            }
        })?;
        let (len, crc) = parse_record_header(&hdr);
        if len as usize > MAX_ENTRY_SIZE {
            return Err(corrupt(format!(
                "{ENTRIES}: entry {i} has impossible length {len}"
            )));
        }
        data.resize(len as usize, 0);
        r.read_exact(&mut data).map_err(|e| {
            if e.kind() == io::ErrorKind::UnexpectedEof {
                corrupt(format!("{ENTRIES}: committed entry {i} is truncated"))
            } else {
                e.into()
            }
        })?;
        if crc32fast::hash(&data) != crc {
            return Err(corrupt(format!(
                "{ENTRIES}: committed entry {i} fails its CRC"
            )));
        }
        slots.extend_from_slice(&encode_slot(i, off, len));
        off += RECORD_HEADER + u64::from(len);
    }
    Ok((slots, off))
}

fn read_head(dir: &Path) -> Result<(u64, Hash)> {
    let s = fs::read_to_string(dir.join(HEAD))?;
    let bad = || corrupt(format!("{HEAD} is malformed"));
    let mut lines = s.strip_suffix('\n').ok_or_else(bad)?.split('\n');
    if lines.next() != Some(HEAD_HEADER) {
        return Err(bad());
    }
    let size = lines
        .next()
        .and_then(crate::proof::parse_decimal)
        .ok_or_else(bad)?;
    let root = lines.next().and_then(Hash::from_hex).ok_or_else(bad)?;
    if lines.next().is_some() {
        return Err(bad());
    }
    Ok((size, root))
}

/// Atomically replaces `HEAD`.
fn write_head(dir: &Path, size: u64, root: &Hash) -> Result<()> {
    let tmp = dir.join(HEAD_TMP);
    {
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp)?;
        f.write_all(format!("{HEAD_HEADER}\n{size}\n{}\n", root.to_hex()).as_bytes())?;
        f.sync_all()?;
    }
    fs::rename(&tmp, dir.join(HEAD))?;
    sync_dir(dir)?;
    Ok(())
}

#[cfg(unix)]
fn sync_dir(dir: &Path) -> io::Result<()> {
    File::open(dir)?.sync_all()
}

#[cfg(not(unix))]
fn sync_dir(_dir: &Path) -> io::Result<()> {
    // Directories cannot be opened for flushing on Windows; NTFS journals
    // the rename itself. This path is untested.
    Ok(())
}

#[cfg(unix)]
fn read_exact_at(f: &File, buf: &mut [u8], off: u64) -> io::Result<()> {
    std::os::unix::fs::FileExt::read_exact_at(f, buf, off)
}

#[cfg(unix)]
fn write_all_at(f: &File, buf: &[u8], off: u64) -> io::Result<()> {
    std::os::unix::fs::FileExt::write_all_at(f, buf, off)
}

#[cfg(windows)]
fn read_exact_at(f: &File, mut buf: &mut [u8], mut off: u64) -> io::Result<()> {
    use std::os::windows::fs::FileExt;
    while !buf.is_empty() {
        match f.seek_read(buf, off) {
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(n) => {
                buf = &mut buf[n..];
                off += n as u64;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

#[cfg(windows)]
fn write_all_at(f: &File, mut buf: &[u8], mut off: u64) -> io::Result<()> {
    use std::os::windows::fs::FileExt;
    while !buf.is_empty() {
        match f.seek_write(buf, off) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(n) => {
                buf = &buf[n..];
                off += n as u64;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}
