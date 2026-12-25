//! RocksDB tags 4 and 5 share one raw LZ4 decoder at node #115 0x616c77c.
use super::ContentsError::{self, InvalidLz4};
use node115_block_handle_codec::decode_varint64;

pub(super) fn split_size(data: &[u8], version: u32) -> Result<(usize, &[u8]), ContentsError> {
    let (size, input) = if version < 2 {
        // The x86-64 legacy reader skips eight bytes but loads only the low word.
        let (header, input) = data.split_first_chunk::<8>().ok_or(InvalidLz4)?;
        (u32::from_le_bytes(header[..4].try_into().unwrap()), input)
    } else {
        // GetVarint32PtrFallback shifts in a u32 and rejects a sixth byte.
        let (value, used) = decode_varint64(data, 0)
            .filter(|(_, used)| *used <= 5)
            .ok_or(InvalidLz4)?;
        (value as u32, &data[used..])
    };
    if size > i32::MAX as u32 || input.len() > i32::MAX as usize {
        return Err(InvalidLz4);
    }
    Ok((size as usize, input))
}

fn length(input: &mut &[u8], nibble: u8) -> Result<usize, ContentsError> {
    let mut len = usize::from(nibble);
    if nibble == 15 {
        loop {
            let byte = input.split_off_first().ok_or(InvalidLz4)?;
            len = len.checked_add(usize::from(*byte)).ok_or(InvalidLz4)?;
            if *byte != 255 {
                break;
            }
        }
    }
    Ok(len)
}

// The size prefix is the destination capacity. The release build returns
// the actual number of decoded bytes, which may be smaller (0x616c793).
pub(super) fn expand(input: &[u8], size: usize, output: &mut Vec<u8>) -> Result<(), ContentsError> {
    expand_with_dictionary(input, size, output, &[])
}

pub(super) fn expand_with_dictionary(
    mut input: &[u8],
    size: usize,
    output: &mut Vec<u8>,
    dictionary: &[u8],
) -> Result<(), ContentsError> {
    if dictionary.len() > i32::MAX as usize || output.len() > size || (size == 0 && input != [0]) {
        return Err(InvalidLz4);
    }
    loop {
        let token = *input.split_off_first().ok_or(InvalidLz4)?;
        let count = length(&mut input, token >> 4)?;
        let (literals, rest) = input.split_at_checked(count).ok_or(InvalidLz4)?;
        if count > size - output.len() {
            return Err(InvalidLz4);
        }
        output.extend_from_slice(literals);
        if rest.is_empty() {
            return Ok(());
        }
        // Each match needs a two-byte distance and a following token.
        // Leave at least five final literals and twelve bytes from match start.
        let space = size - output.len();
        if rest.len() < 2 + 1 + 5 || space < 12 {
            return Err(InvalidLz4);
        }
        let distance = usize::from(u16::from_le_bytes([rest[0], rest[1]]));
        if distance == 0 {
            return Err(InvalidLz4);
        }
        input = &rest[2..];
        let mut remaining = length(&mut input, token & 15)?
            .checked_add(4)
            .ok_or(InvalidLz4)?;
        if remaining > space - 5 {
            return Err(InvalidLz4);
        }
        // The table dictionary immediately precedes byte zero of this block.
        // The u16 distance can address at most its last 65,535 bytes.
        if distance > output.len() {
            let back = distance - output.len();
            let start = dictionary.len().checked_sub(back).ok_or(InvalidLz4)?;
            let count = remaining.min(back);
            output.extend_from_slice(&dictionary[start..start + count]);
            remaining -= count;
            if remaining == 0 {
                continue;
            }
            // The match crossed the boundary. Its next byte is output[0].
        }
        // A short distance repeats the bytes just produced by this same match.
        let start = output.len() - distance;
        while remaining != 0 {
            let count = remaining.min(output.len() - start);
            output.extend_from_within(start..start + count);
            remaining -= count;
        }
    }
}
