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

/// A decoded block paired with the exact bytes and trailer fields needed for
/// integrity verification using the checksum type from the table footer.
#[derive(Debug, Eq, PartialEq)]
#[must_use = "verify the stored checksum before trusting the decoded contents"]
pub struct UnverifiedBlockContents<'a> {
    pub stored_payload: &'a [u8],
    pub compression: u8,
    pub stored_checksum: u32,
    pub unverified_contents: Cow<'a, [u8]>,
}

impl<'a> OfflineBlockReader<'a> {
    /// Decode the block and preserve its stored payload and trailer metadata.
    /// A successful decode establishes no integrity guarantee. Verify the
    /// stored bytes and compression code before passing the contents onward.
    pub fn read_block_contents(
        &self,
        handle: BlockHandle,
        limit: usize,
    ) -> Result<UnverifiedBlockContents<'a>, ContentsError> {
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
        let compression = trailer[0];
        let stored_checksum = u32::from_le_bytes([trailer[1], trailer[2], trailer[3], trailer[4]]);
        let size = match compression {
            0 => data.len(),
            1 => snap::raw::decompress_len(data).map_err(|_| ContentsError::InvalidSnappy)?,
            other => return Err(ContentsError::UnsupportedCompression(other)),
        };
        if size > limit {
            return Err(ContentsError::OutputLimit { size, limit });
        }
        let unverified_contents = if compression == 0 {
            Cow::Borrowed(data)
        } else {
            let mut output = Vec::new();
            output
                .try_reserve_exact(size)
                .map_err(|_| ContentsError::Allocation)?;
            output.resize(size, 0);
            snap::raw::Decoder::new()
                .decompress(data, &mut output)
                .map_err(|_| ContentsError::InvalidSnappy)?;
            Cow::Owned(output)
        };
        Ok(UnverifiedBlockContents {
            stored_payload: data,
            compression,
            stored_checksum,
            unverified_contents,
        })
    }
}
