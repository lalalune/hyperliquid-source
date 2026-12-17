//! Decode one value of a block-based table index. The key delta is handled by its block iterator.
#[path = "restart_encode.rs"]
pub mod restart_encode;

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

/// Value-side state of the shortened-index builder at #115 0x6145440.
/// Key shortening, first-key capture and restart scheduling belong to callers.
#[derive(Debug)]
pub struct IndexValueEncoder {
    delta_enabled: bool,
    include_first_key: bool,
    previous: BlockHandle,
}

/// Both representations passed by the native index builder to BlockBuilder.
#[derive(Debug, PartialEq, Eq)]
pub struct IndexValueCandidates {
    pub absolute: Vec<u8>,
    pub delta: Vec<u8>,
    delta_enabled: bool,
}

impl IndexValueEncoder {
    pub fn new(delta_enabled: bool, include_first_key: bool) -> Self {
        Self {
            delta_enabled,
            include_first_key,
            previous: BlockHandle { offset: 0, size: 0 },
        }
    }

    /// Produce candidates and advance the previous handle, including when delta
    /// encoding is disabled. A (0, 0) previous handle suppresses the delta call.
    /// `first_key` is the current block's captured first internal key.
    pub fn encode(&mut self, handle: BlockHandle, first_key: &[u8]) -> IndexValueCandidates {
        let entry = IndexEntry {
            handle,
            first_internal_key: self.include_first_key.then_some(first_key),
        };
        let mut absolute = Vec::new();
        let mut delta = Vec::new();
        entry.append_to(&mut absolute, None);
        if self.delta_enabled && (self.previous.offset != 0 || self.previous.size != 0) {
            entry.append_to(&mut delta, Some(self.previous));
        }
        self.previous = handle;
        IndexValueCandidates {
            absolute,
            delta,
            delta_enabled: self.delta_enabled,
        }
    }
}

impl IndexValueCandidates {
    /// Selection at #115 0x612a29a: use a delta only for a nonzero shared-key
    /// prefix. A non-restart entry with no common prefix also uses absolute.
    /// The caller must supply the actual encoded shared count; restart entries
    /// and the first entry have zero. Native code does not validate availability
    /// of the delta slice, and neither does this operation.
    pub fn selected(&self, shared_key_bytes: usize) -> &[u8] {
        if self.delta_enabled && shared_key_bytes != 0 {
            &self.delta
        } else {
            &self.absolute
        }
    }
}
