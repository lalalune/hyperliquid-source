//! Integrity checks for the five-byte trailer following a stored table block.
use super::{BlockReadError, OfflineBlockReader};
use node115_block_handle_codec::BlockHandle;
use twox_hash::{XxHash3_64, XxHash32, XxHash64};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StoredBlock<'a> {
    pub payload: &'a [u8],
    /// The on-disk compression code. This API returns bytes before decompression.
    pub compression: u8,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StoredBlockError {
    Block(BlockReadError),
    MissingTrailer,
    UnknownChecksum(u8),
    ChecksumMismatch { stored: u32, computed: u32 },
}

fn masked_crc32c(data: &[u8]) -> u32 {
    let mut crc = !0_u32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let polynomial = 0x82f6_3b78 & 0_u32.wrapping_sub(crc & 1);
            crc = (crc >> 1) ^ polynomial;
        }
    }
    (!crc).rotate_right(15).wrapping_add(0xa282_ead8)
}

impl<'a> OfflineBlockReader<'a> {
    /// Read the block and verify its stored checksum using the type from the SST footer.
    /// A footer with checksum type zero requires a zero trailer word and provides no integrity check.
    pub fn read_stored_block(
        &self,
        handle: BlockHandle,
        checksum_type: u8,
    ) -> Result<StoredBlock<'a>, StoredBlockError> {
        let payload = self.read_handle(handle).map_err(StoredBlockError::Block)?;
        let size = handle
            .size
            .checked_add(5)
            .ok_or(StoredBlockError::MissingTrailer)?;
        let frame = self
            .read_handle(BlockHandle { size, ..handle })
            .map_err(|_| StoredBlockError::MissingTrailer)?;
        let (tagged, stored_bytes) = frame
            .split_last_chunk::<4>()
            .ok_or(StoredBlockError::MissingTrailer)?;
        let compression = tagged[payload.len()];
        let computed = match checksum_type {
            0 => 0,
            1 => masked_crc32c(tagged),
            2 => XxHash32::oneshot(0, tagged),
            3 => XxHash64::oneshot(0, tagged) as u32,
            4 => {
                (XxHash3_64::oneshot(payload) as u32)
                    ^ u32::from(compression).wrapping_mul(0x6b90_83d9)
            }
            other => return Err(StoredBlockError::UnknownChecksum(other)),
        };
        let stored = u32::from_le_bytes(*stored_bytes);
        if stored != computed {
            return Err(StoredBlockError::ChecksumMismatch { stored, computed });
        }
        Ok(StoredBlock {
            payload,
            compression,
        })
    }
}
