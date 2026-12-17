extern crate alloc;
use alloc::vec::Vec;
use node115_varint_buffer_writer::{Error, write_u64};

/// Logical view of one 0x810-byte input group at node #115 VA 0x5b3e0b0.
/// The native buffer precedes both words in memory and follows them on wire.
pub struct Block<'a> {
    pub bytes: &'a [u8; 2048],
    pub words: [u64; 2],
}

/// Stop at the first refused growth. As with write_u64, this exposes a
/// snapshot at the native fatal boundary. A block's bytes commit together.
pub fn write_three_blocks(vector: &mut Vec<u8>, blocks: &[Block<'_>; 3]) -> Result<(), Error> {
    for block in blocks {
        for word in block.words {
            write_u64(vector, word)?;
        }
        vector
            .try_reserve(block.bytes.len())
            .map_err(|_| Error::PayloadGrowth)?;
        vector.extend_from_slice(block.bytes);
    }
    Ok(())
}
