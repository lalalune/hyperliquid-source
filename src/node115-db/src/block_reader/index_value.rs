//! Decode one value of a block-based table index. The key delta is handled by its block iterator.
use node115_block_handle_codec::{BlockHandle, InputSlice, decode_into, decode_varint64};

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
