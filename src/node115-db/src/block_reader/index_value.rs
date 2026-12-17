//! Decode one value of a block-based table index. The key delta is handled by its block iterator.
use node115_block_handle_codec::{
    BlockHandle, InputSlice, decode_into, decode_varint64, encode_varint64,
};

#[derive(Debug, PartialEq, Eq)]
pub struct IndexEntry<'a> {
    pub handle: BlockHandle,
    pub first_internal_key: Option<&'a [u8]>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum IndexError {
    Handle,
    Delta,
    FirstKey,
}

impl<'a> IndexEntry<'a> {
    /// Append the #115 SST index value representation (0x61680c0).
    ///
    /// With a previous handle, only the wrapping size difference is encoded;
    /// the offset is implicit and must be previous.offset + previous.size + 5
    /// for a subsequent decode to reproduce it. The native encoder does not
    /// check that precondition. Without a previous handle both fields are
    /// written. Some(first_key), including an empty key, enables the optional
    /// length-prefixed field. Its wire length is the low 32 bits of the length,
    /// while the complete key is appended, as in the native Slice path.
    pub fn append_to(&self, output: &mut Vec<u8>, previous: Option<BlockHandle>) {
        if let Some(previous) = previous {
            let difference = self.handle.size.wrapping_sub(previous.size);
            let zigzag = difference.wrapping_shl(1) ^ ((difference as i64 >> 63) as u64);
            encode_varint64(zigzag, output);
        } else {
            encode_varint64(self.handle.offset, output);
            encode_varint64(self.handle.size, output);
        }
        if let Some(key) = self.first_internal_key {
            encode_varint64(key.len() as u32 as u64, output);
            output.extend_from_slice(key);
        }
    }

    pub fn read(
        input: &'a [u8],
        previous: Option<BlockHandle>,
        has_first_key: bool,
    ) -> Result<(Self, &'a [u8]), IndexError> {
        let (handle, rest) = if let Some(previous) = previous {
            let (encoded, n) = decode_varint64(input, 0).ok_or(IndexError::Delta)?;
            let delta = ((encoded >> 1) as i64) ^ -((encoded & 1) as i64);
            (
                BlockHandle {
                    offset: previous.offset.wrapping_add(previous.size).wrapping_add(5),
                    size: previous.size.wrapping_add_signed(delta),
                },
                &input[n..],
            )
        } else {
            let mut cursor = InputSlice::new(input);
            let mut handle = BlockHandle::default();
            if !decode_into(&mut handle, &mut cursor).is_ok() {
                return Err(IndexError::Handle);
            }
            (handle, &input[cursor.position()..])
        };
        if !has_first_key {
            return Ok((
                Self {
                    handle,
                    first_internal_key: None,
                },
                rest,
            ));
        }
        // The reference varint32 fallback consumes at most five bytes and
        // accumulates in a u32, discarding high bits of the fifth byte.
        // Preserve that width before checking the remaining first-key bytes.
        let (size, used) = decode_varint64(rest, 0)
            .filter(|(_, n)| *n <= 5)
            .ok_or(IndexError::FirstKey)?;
        let (key, remaining) = rest[used..]
            .split_at_checked(size as u32 as usize)
            .ok_or(IndexError::FirstKey)?;
        Ok((
            Self {
                handle,
                first_internal_key: Some(key),
            },
            remaining,
        ))
    }
}
