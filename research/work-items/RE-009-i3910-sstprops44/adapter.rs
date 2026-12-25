// MIT. Parent module in the isolated parser test.
use super::footer::TableFooter;
use super::stored_block::StoredBlockError;
use super::{BlockHandle, OfflineBlockReader};
mod properties;
pub use properties::PropertyError;

pub fn inspect(data: &[u8], largest: Option<u64>, offset: u64, size: u64, limit: usize) -> String {
    let reader = OfflineBlockReader::new(data);
    let footer = TableFooter::read_block_based(data).unwrap();
    match properties::read(
        &reader,
        &footer,
        Some(BlockHandle { offset, size }),
        largest,
        limit,
    ) {
        Ok(p) => format!(
            "ok {} {} {} {}",
            p.index.kind as u8,
            p.index.includes_sequence as u8,
            p.index.full_values as u8,
            p.global_seqno.unwrap_or(u64::MAX)
        ),
        Err(err) => format!("{err:?}"),
    }
}
