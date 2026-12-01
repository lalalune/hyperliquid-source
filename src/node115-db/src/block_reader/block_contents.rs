//! Logical block bytes for the uncompressed and raw Snappy block-table encodings.
use super::{BlockHandle, BlockReadError, OfflineBlockReader};
use std::borrow::Cow;
#[derive(Debug, Eq, PartialEq)]
pub enum ContentsError {
    Block(BlockReadError),
    MissingTrailer,
    UnsupportedCompression(u8),
    InvalidSnappy,
    OutputLimit { size: usize, limit: usize },
    Allocation,
}
impl<'a> OfflineBlockReader<'a> {
    /// Reads the stored payload and five-byte trailer. The checksum has to be
    /// verified separately using the checksum type from this table's footer.
    pub fn read_block_contents(
        &self,
        handle: BlockHandle,
        limit: usize,
    ) -> Result<Cow<'a, [u8]>, ContentsError> {
        let data = self.read_handle(handle).map_err(ContentsError::Block)?;
        let end = handle
            .offset
            .checked_add(handle.size)
            .and_then(|n| usize::try_from(n).ok())
            .ok_or(ContentsError::MissingTrailer)?;
        let trailer = self
            .backing
            .get(end..)
            .and_then(|tail| tail.get(..5))
            .ok_or(ContentsError::MissingTrailer)?;
        let size = match trailer[0] {
            0 => data.len(),
            1 => snap::raw::decompress_len(data).map_err(|_| ContentsError::InvalidSnappy)?,
            other => return Err(ContentsError::UnsupportedCompression(other)),
        };
        if size > limit {
            return Err(ContentsError::OutputLimit { size, limit });
        }
        if trailer[0] == 0 {
            return Ok(Cow::Borrowed(data));
        }
        let mut output = Vec::new();
        output
            .try_reserve_exact(size)
            .map_err(|_| ContentsError::Allocation)?;
        output.resize(size, 0);
        snap::raw::Decoder::new()
            .decompress(data, &mut output)
            .map_err(|_| ContentsError::InvalidSnappy)?;
        Ok(Cow::Owned(output))
    }
}
