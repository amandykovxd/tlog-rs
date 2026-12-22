use std::io;

/// Errors returned by this crate.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// An I/O error from the underlying storage.
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),

    /// A request referred to a leaf index or tree size that does not exist,
    /// or was otherwise out of range (for example `old > new`).
    #[error("out of range: {0}")]
    OutOfRange(String),

    /// On-disk state is inconsistent in a way that cannot be explained by an
    /// interrupted append. This is never repaired automatically.
    #[error("storage corruption: {0}")]
    Corrupt(String),

    /// The log directory is locked by another process.
    #[error("log is locked by another process: {0}")]
    Locked(String),

    /// An entry larger than [`crate::MAX_ENTRY_SIZE`] was rejected.
    #[error("entry too large: {size} bytes (limit {limit})")]
    EntryTooLarge {
        /// Size of the rejected entry.
        size: usize,
        /// The configured limit.
        limit: usize,
    },

    /// An entry does not fit in a C2SP `tlog-tiles` entry bundle (see
    /// [`crate::tiles::MAX_BUNDLE_ENTRY_SIZE`]), so no tree that contains it
    /// can be exported as tiles.
    #[error(
        "entry {index} is {size} bytes, but a tlog-tiles entry bundle holds at most {} bytes \
         per entry; only trees up to size {index} can be exported",
        crate::tiles::MAX_BUNDLE_ENTRY_SIZE
    )]
    EntryTooLargeForBundle {
        /// Index of the entry.
        index: u64,
        /// Size of the entry in bytes.
        size: usize,
    },

    /// Text input (proof, checkpoint, note, key) could not be parsed.
    #[error("malformed input: {0}")]
    Malformed(String),

    /// A proof or signature failed verification.
    #[error("verification failed: {0}")]
    Verification(String),
}

/// Shorthand for `Result<T, tlog_rs::Error>`.
pub type Result<T> = std::result::Result<T, Error>;
