//! Payload dispatch for the block-based SST reader in Linux node #115.
mod bzip2;
mod dictionary;
mod hash;
mod index;
mod lookup;
mod lz4;
mod partition;
mod properties;
mod zstd;

pub use index::{IndexLookupError, select_index_handle};
pub use lookup::{LookupError, Point, TableLookup};
pub use properties::PropertyError;

use super::footer::{FooterError, TableFooter};
use super::stored_block::{StoredBlock, StoredBlockError};
use super::{BlockHandle, BlockReadError, OfflineBlockReader};
use std::borrow::Cow;

#[derive(Debug, Eq, PartialEq)]
pub enum ContentsError {
    Block(BlockReadError),
    MissingTrailer,
    UnsupportedCompression(u8),
    InvalidSnappy,
    InvalidZlib,
    InvalidBzip2,
    InvalidLz4,
    InvalidZstd,
    OutputLimit { size: usize, limit: usize },
    Allocation,
}

#[derive(Debug, Eq, PartialEq)]
pub enum TableBlockError {
    Footer(FooterError),
    Stored(StoredBlockError),
    Contents(ContentsError),
    MetaIndex(StoredBlockError),
    Dictionary(StoredBlockError),
    InvalidMetaIndex,
    InvalidDictionaryHandle,
    CompressedMetaIndex(u8),
    CompressedDictionary(u8),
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
    /// Read a known data handle from a complete block-based table. Check the
    /// stored bytes first. For LZ4 and Zstd, resolve the table's compression
    /// dictionary through the metaindex before interpreting any distances.
    ///
    /// This checks the records used by the read, without opening the index,
    /// properties or unrelated data blocks. The caller selects the handle.
    /// A checksum cannot authenticate the contents of a substituted table.
    pub fn read_table_data_block(
        &self,
        handle: BlockHandle,
        limit: usize,
    ) -> Result<Cow<'a, [u8]>, TableBlockError> {
        let (footer, block) = self.checked_frame(handle)?;
        let dictionary = match block.compression {
            4 | 5 | 7 | 64 => self.compression_dictionary(&footer, handle)?,
            _ => &[][..],
        };
        decode(
            block.payload,
            block.compression,
            footer.format_version,
            limit,
            dictionary,
        )
        .map_err(TableBlockError::Contents)
    }

    /// Read a table block with the footer-selected checksum policy. Check the
    /// stored payload and compression byte before allocating decoder output,
    /// as in BlockFetcher at 0x61596a8. Checksum type zero provides no integrity.
    /// The backing must contain the complete footer after this block's trailer.
    /// Use only after establishing that the block needs no external dictionary.
    /// A Zstd frame ID of zero alone cannot establish this. For data handles
    /// in complete tables, prefer [Self::read_table_data_block].
    pub fn read_checked_block_contents(
        &self,
        handle: BlockHandle,
        limit: usize,
    ) -> Result<Cow<'a, [u8]>, TableBlockError> {
        let (footer, block) = self.checked_frame(handle)?;
        decode(
            block.payload,
            block.compression,
            footer.format_version,
            limit,
            &[],
        )
        .map_err(TableBlockError::Contents)
    }

    fn checked_frame(
        &self,
        handle: BlockHandle,
    ) -> Result<(TableFooter, StoredBlock<'a>), TableBlockError> {
        let (_, suffix) = self.trailer(handle).map_err(TableBlockError::Contents)?;
        let footer = TableFooter::read_block_based(suffix).map_err(TableBlockError::Footer)?;
        let block = self
            .read_stored_block(handle, footer.checksum_type)
            .map_err(TableBlockError::Stored)?;
        Ok((footer, block))
    }

    /// Decode the block and preserve its stored payload and trailer metadata.
    /// Plain and Snappy frames work in isolation. The other known table
    /// codecs require a complete footer. The caller must establish that the
    /// block needs no external dictionary.
    /// A successful decode establishes no integrity guarantee. Verify the
    /// stored bytes and compression code before passing the contents onward.
    pub fn read_block_contents(
        &self,
        handle: BlockHandle,
        limit: usize,
    ) -> Result<UnverifiedBlockContents<'a>, ContentsError> {
        let data = self.read_handle(handle).map_err(ContentsError::Block)?;
        let (trailer, suffix) = self.trailer(handle)?;
        let compression = trailer[0];
        let stored_checksum = u32::from_le_bytes([trailer[1], trailer[2], trailer[3], trailer[4]]);
        let version = match compression {
            0 | 1 => 0,
            2..=5 | 7 | 64 => {
                TableFooter::read_block_based(suffix)
                    .map_err(|_| ContentsError::UnsupportedCompression(compression))?
                    .format_version
            }
            other => return Err(ContentsError::UnsupportedCompression(other)),
        };
        Ok(UnverifiedBlockContents {
            stored_payload: data,
            compression,
            stored_checksum,
            unverified_contents: decode(data, compression, version, limit, &[])?,
        })
    }

    fn trailer(&self, handle: BlockHandle) -> Result<(&'a [u8; 5], &'a [u8]), ContentsError> {
        let end = handle
            .offset
            .checked_add(handle.size)
            .and_then(|n| usize::try_from(n).ok())
            .ok_or(ContentsError::MissingTrailer)?;
        self.backing
            .get(end..)
            .and_then(|tail| tail.split_first_chunk::<5>())
            .ok_or(ContentsError::MissingTrailer)
    }
}

fn decode<'a>(
    data: &'a [u8],
    compression: u8,
    version: u32,
    limit: usize,
    dictionary: &[u8],
) -> Result<Cow<'a, [u8]>, ContentsError> {
    let (size, input) = match compression {
        0 => (data.len(), data),
        1 => (
            snap::raw::decompress_len(data).map_err(|_| ContentsError::InvalidSnappy)?,
            data,
        ),
        // At 0x616c62b RocksDB passes null allocators to a Z_SOLO build.
        // Both version routes fail before the first inflate call.
        2 => return Err(ContentsError::InvalidZlib),
        3 => return bzip2::decode(data, version, limit).map(Cow::Owned),
        4 | 5 => lz4::split_size(data, version)?,
        7 | 64 if dictionary.is_empty() => return zstd::decode(data, limit).map(Cow::Owned),
        7 | 64 => return zstd::decode_with_dictionary(data, limit, dictionary).map(Cow::Owned),
        other => return Err(ContentsError::UnsupportedCompression(other)),
    };
    if size > limit {
        return Err(ContentsError::OutputLimit { size, limit });
    }
    if compression == 0 {
        return Ok(Cow::Borrowed(data));
    }
    let mut output = Vec::new();
    output
        .try_reserve_exact(size)
        .map_err(|_| ContentsError::Allocation)?;
    if compression == 1 {
        output.resize(size, 0);
        snap::raw::Decoder::new()
            .decompress(input, &mut output)
            .map_err(|_| ContentsError::InvalidSnappy)?;
    } else if dictionary.is_empty() {
        lz4::expand(input, size, &mut output)?;
    } else {
        lz4::expand_with_dictionary(input, size, &mut output, dictionary)?;
    }
    Ok(Cow::Owned(output))
}
