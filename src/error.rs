/// Errors returned by this crate.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// A request referred to a leaf index or tree size that does not exist,
    /// or was otherwise out of range (for example `old > new`).
    #[error("out of range: {0}")]
    OutOfRange(String),
}

/// Shorthand for `Result<T, tlog_rs::Error>`.
pub type Result<T> = std::result::Result<T, Error>;
