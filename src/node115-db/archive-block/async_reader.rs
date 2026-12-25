//! #115 archive reads across the blocking task boundary. See RE-009-node115-archive-joins.
//! The callers copy an additional 17-byte argument, which neither read inspects.
//! Keep its meaning open. The native probe supplies one candidate layout.
use crate::checked::CheckedArchiveRow;
use crate::reader::{BlockReader, InvalidBlockHeight};
use crate::stored::StoredDecodeError;
use std::fmt;
use tokio::task::{JoinError, spawn_blocking};

const NAME: &str = "evm_archive_block";

/// The relative dispatch table at 0x47b390 fixes this order. The point read
/// produces InvalidHeight or Join. Decode retains the stored diagnostic, which
/// can contain the entire encoded value and must stay out of RPC responses.
#[derive(Debug)]
pub enum ReaderError {
    InvalidHeight(u64),
    DailyLimit(u64),
    Join(anyhow::Error),
    RocksDb(String),
    Decode(String),
}

impl From<StoredDecodeError> for ReaderError {
    fn from(StoredDecodeError::Message(text): StoredDecodeError) -> Self {
        Self::Decode(text)
    }
}

impl fmt::Display for ReaderError {
    #[inline(never)]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidHeight(h) => write!(f, "invalid block height: {h}"),
            Self::DailyLimit(limit) => {
                write!(f, "More than {limit} archived blocks queried in one day")
            }
            Self::Join(error) => write!(f, "Tokio spawn_blocking join: {error:?}"),
            Self::RocksDb(error) => write!(f, "rocks db error: {error}"),
            Self::Decode(error) => write!(f, "could not deserialize db value: {error}"),
        }
    }
}

impl std::error::Error for ReaderError {}

// The shared formatter takes a reference to the label saved in the future.
#[inline(never)]
pub(crate) fn join_error(label: &&str, error: JoinError) -> anyhow::Error {
    anyhow::anyhow!("{}: {error}", *label)
}

pub(crate) async fn background<T: Send + 'static>(
    task: impl FnOnce() -> T + Send + 'static,
    label: &str,
) -> anyhow::Result<T> {
    spawn_blocking(task)
        .await
        .map_err(|error| join_error(&label, error))
}

/// Consumes a reader clone. As in the synchronous body, missing or unreadable
/// rows report the requested height. Task failures carry a separate diagnostic.
pub async fn block(
    reader: BlockReader,
    height: u64,
    _context: impl Copy + Send,
) -> Result<CheckedArchiveRow, ReaderError> {
    background(
        move || {
            reader
                .block(height)
                .map_err(|InvalidBlockHeight(n)| ReaderError::InvalidHeight(n))
        },
        &format!("{} BlockReader::block", NAME),
    )
    .await
    .map_err(ReaderError::Join)?
}

/// Return just the admitted rows. The completeness check is in the caller.
pub async fn range_query_inclusive(
    reader: BlockReader,
    start: u64,
    end: u64,
    _context: impl Copy + Send,
) -> Result<Vec<CheckedArchiveRow>, ReaderError> {
    background(
        move || reader.range_query_inclusive(start, end),
        &format!("{} BlockReader::range_query_inclusive", NAME),
    )
    .await
    .map_err(ReaderError::Join)
}

/// Caller projection at 0x2a0acc0. Only the three observed outcomes are
/// represented. No RPC error names or wire encoding are implied.
#[derive(Debug)]
pub enum RangeResult {
    Rejected,
    Failed(ReaderError),
    Complete(Vec<CheckedArchiveRow>),
}

pub async fn read_complete_range(
    reader: &BlockReader,
    start: u64,
    end: u64,
    context: impl Copy + Send,
) -> RangeResult {
    let Some(expected) = end
        .checked_sub(start)
        .and_then(|distance| distance.checked_add(1))
    else {
        return RangeResult::Rejected;
    };
    match range_query_inclusive(reader.clone(), start, end, context).await {
        Ok(rows) if rows.len() as u64 == expected => RangeResult::Complete(rows),
        Ok(_) => RangeResult::Rejected,
        Err(error) => RangeResult::Failed(error),
    }
}
