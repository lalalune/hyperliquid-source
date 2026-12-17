//! Stored range-deletion metadata from bytewise, timestamp-free RocksDB tables.
use node115_block_handle_codec::decode_varint64;

#[derive(Debug, PartialEq, Eq)]
pub struct RangeDeletion<'a> {
    pub start: &'a [u8],
    pub end: &'a [u8],
    pub sequence: u64,
}
#[derive(Debug, PartialEq, Eq)]
pub enum RangeError {
    RestartDirectory,
    Entry,
    InternalKey,
    EmptyRange,
}

fn length(data: &[u8], cursor: &mut usize) -> Result<usize, RangeError> {
    let (value, next) = decode_varint64(data, *cursor).ok_or(RangeError::Entry)?;
    if next - *cursor > 5 || value > u64::from(u32::MAX) {
        return Err(RangeError::Entry);
    }
    *cursor = next;
    usize::try_from(value).map_err(|_| RangeError::Entry)
}
/// Each entry of a range-deletion block is its own restart. Internal keys carry
/// an eight-byte trailer; their values hold the exclusive user-key endpoints.
pub fn decode_range_deletions(data: &[u8]) -> Result<Vec<RangeDeletion<'_>>, RangeError> {
    let (body, count) = data
        .split_last_chunk::<4>()
        .ok_or(RangeError::RestartDirectory)?;
    let count = u32::from_le_bytes(*count) as usize;
    let dir_bytes = count.checked_mul(4).ok_or(RangeError::RestartDirectory)?;
    let boundary = body
        .len()
        .checked_sub(dir_bytes)
        .ok_or(RangeError::RestartDirectory)?;
    let (entries, directory) = body.split_at(boundary);
    if count == 0 || directory.get(..4) != Some(&[0, 0, 0, 0]) {
        return Err(RangeError::RestartDirectory);
    }
    if entries.is_empty() {
        return if count == 1 {
            Ok(Vec::new())
        } else {
            Err(RangeError::RestartDirectory)
        };
    }
    let mut rows = Vec::new();
    let mut cursor = 0;
    for offset in directory.chunks_exact(4) {
        if u32::from_le_bytes(offset.try_into().unwrap()) as usize != cursor {
            return Err(RangeError::RestartDirectory);
        }
        if length(entries, &mut cursor)? != 0 {
            return Err(RangeError::Entry);
        }
        let k = length(entries, &mut cursor)?;
        let v = length(entries, &mut cursor)?;
        let tail = entries.get(cursor..).ok_or(RangeError::Entry)?;
        let (key, tail) = tail.split_at_checked(k).ok_or(RangeError::Entry)?;
        let end = tail.get(..v).ok_or(RangeError::Entry)?;
        let (start, footer) = key.split_last_chunk::<8>().ok_or(RangeError::InternalKey)?;
        let packed = u64::from_le_bytes(*footer);
        if packed as u8 != 15 {
            return Err(RangeError::InternalKey);
        }
        if start >= end {
            return Err(RangeError::EmptyRange);
        }
        rows.push(RangeDeletion {
            start,
            end,
            sequence: packed >> 8,
        });
        cursor += k + v;
    }
    if cursor != entries.len() {
        return Err(RangeError::RestartDirectory);
    }
    Ok(rows)
}
pub fn covering_sequence(rows: &[RangeDeletion<'_>], key: &[u8], snapshot: u64) -> Option<u64> {
    rows.iter()
        .filter(|row| row.start <= key && key < row.end && row.sequence <= snapshot)
        .map(|row| row.sequence)
        .max()
}
