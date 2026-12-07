//! Decode a complete uncompressed binary-search data block, retaining its restart contract.
use node115_block_handle_codec::decode_varint64;

#[derive(Debug, PartialEq, Eq)]
pub enum DataBlockError {
    Footer,
    Restart,
    Entry,
}

fn length(input: &[u8], position: &mut usize) -> Result<usize, DataBlockError> {
    let (num, end) = decode_varint64(input, *position).ok_or(DataBlockError::Entry)?;
    if end - *position > 5 {
        return Err(DataBlockError::Entry);
    }
    *position = end;
    usize::try_from(num).map_err(|_| DataBlockError::Entry)
}

/// Return reconstructed keys and borrowed values in stored order.
///
/// This checks entry and restart structure. A caller using these rows for
/// lookup is responsible for validating strict internal-key order under the
/// table's comparator, including uniqueness.
pub fn read_data_entries(block: &[u8]) -> Result<Vec<(Vec<u8>, &[u8])>, DataBlockError> {
    let (content, footer) = block
        .split_last_chunk::<4>()
        .ok_or(DataBlockError::Footer)?;
    let count = u32::from_le_bytes(*footer);
    if count == 0 || count & 0x8000_0000 != 0 {
        return Err(DataBlockError::Footer);
    }
    let restart_len = (count as usize)
        .checked_mul(4)
        .ok_or(DataBlockError::Footer)?;
    let entries_end = content
        .len()
        .checked_sub(restart_len)
        .ok_or(DataBlockError::Footer)?;
    let (entries, restart_bytes) = content.split_at(entries_end);
    let mut restarts = restart_bytes
        .chunks_exact(4)
        .map(|b| u32::from_le_bytes(b.try_into().unwrap()) as usize)
        .peekable();
    if restarts.peek() != Some(&0) {
        return Err(DataBlockError::Restart);
    }
    if entries.is_empty() {
        return if count == 1 {
            Ok(Vec::new())
        } else {
            Err(DataBlockError::Restart)
        };
    }
    let mut pos = 0;
    let mut previous = Vec::new();
    let mut rows = Vec::new();
    while pos < entries.len() {
        let start = pos;
        let shared = length(entries, &mut pos)?;
        let unshared = length(entries, &mut pos)?;
        let value_len = length(entries, &mut pos)?;
        if restarts.peek() == Some(&start) {
            if shared != 0 {
                return Err(DataBlockError::Restart);
            }
            restarts.next();
        }
        if shared > previous.len() {
            return Err(DataBlockError::Entry);
        }
        let (suffix, rest) = entries[pos..]
            .split_at_checked(unshared)
            .ok_or(DataBlockError::Entry)?;
        let (value, after) = rest
            .split_at_checked(value_len)
            .ok_or(DataBlockError::Entry)?;
        pos = entries.len() - after.len();
        if restarts.peek().is_some_and(|&next| next < pos) {
            return Err(DataBlockError::Restart);
        }
        previous.truncate(shared);
        previous.extend_from_slice(suffix);
        rows.push((previous.clone(), value));
    }
    if restarts.next().is_some() {
        return Err(DataBlockError::Restart);
    }
    Ok(rows)
}
