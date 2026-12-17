//! Resolve one ordinary uncompressed external blob reference in an offline checkpoint.
use node115_block_handle_codec::decode_varint64;

const MAGIC: u32 = 0x248f37;
const HEADER: usize = 30;
const FOOTER: usize = 32;
const RECORD: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlobError {
    BadIndex,
    UnsupportedIndex(u8),
    WrongFile,
    WrongFamily,
    UnsupportedTtl,
    UnsupportedCompression,
    BadHeader,
    BadFooter,
    BadOffset,
    BadRecord,
    WrongKey,
    Checksum,
}

fn u32le(bytes: &[u8]) -> u32 {
    u32::from_le_bytes(bytes[..4].try_into().unwrap())
}

fn u64le(bytes: &[u8]) -> u64 {
    u64::from_le_bytes(bytes[..8].try_into().unwrap())
}

fn masked_crc(bytes: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &byte in bytes {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0x82f6_3b78 & 0u32.wrapping_sub(crc & 1));
        }
    }
    (!crc).rotate_right(15).wrapping_add(0xa282_ead8)
}

/// Validate the companion file framing and return the borrowed value at the SST index.
/// A resolved record requires a nonzero footer count. This point lookup does
/// not enumerate all records to verify the exact total.
/// The file number is supplied by the file inventory, and the column-family ID by the caller.
pub fn read_external_blob<'a>(
    file: &'a [u8],
    file_number: u64,
    family: u32,
    key: &[u8],
    index: &[u8],
) -> Result<&'a [u8], BlobError> {
    let (&tag, _) = index.split_first().ok_or(BlobError::BadIndex)?;
    if tag != 1 {
        return Err(BlobError::UnsupportedIndex(tag));
    }
    let (expected_file, pos) = decode_varint64(index, 1).ok_or(BlobError::BadIndex)?;
    let (offset, pos) = decode_varint64(index, pos).ok_or(BlobError::BadIndex)?;
    let (length, pos) = decode_varint64(index, pos).ok_or(BlobError::BadIndex)?;
    let [compression] = &index[pos..] else {
        return Err(BlobError::BadIndex);
    };
    if expected_file != file_number {
        return Err(BlobError::WrongFile);
    }

    let header = file.get(..HEADER).ok_or(BlobError::BadHeader)?;
    if u32le(header) != MAGIC || u32le(&header[4..]) != 1 {
        return Err(BlobError::BadHeader);
    }
    if u32le(&header[8..]) != family {
        return Err(BlobError::WrongFamily);
    }
    if header[12] & 1 != 0 || header[14..30] != [0; 16] {
        return Err(BlobError::UnsupportedTtl);
    }
    if *compression != 0 || header[13] != 0 {
        return Err(BlobError::UnsupportedCompression);
    }
    let footer_start = file
        .len()
        .checked_sub(FOOTER)
        .filter(|&x| x >= HEADER)
        .ok_or(BlobError::BadFooter)?;
    let footer = &file[footer_start..];
    if u32le(footer) != MAGIC
        || masked_crc(&footer[..28]) != u32le(&footer[28..])
        || u64le(&footer[4..]) == 0
    {
        return Err(BlobError::BadFooter);
    }
    if footer[12..28] != [0; 16] {
        return Err(BlobError::UnsupportedTtl);
    }

    let value_offset = usize::try_from(offset).map_err(|_| BlobError::BadOffset)?;
    let size = usize::try_from(length).map_err(|_| BlobError::BadOffset)?;
    let key_offset = value_offset
        .checked_sub(key.len())
        .ok_or(BlobError::BadOffset)?;
    let start = key_offset
        .checked_sub(RECORD)
        .filter(|&x| x >= HEADER)
        .ok_or(BlobError::BadOffset)?;
    let end = value_offset
        .checked_add(size)
        .filter(|&x| x <= footer_start)
        .ok_or(BlobError::BadOffset)?;
    let record = &file[start..key_offset];
    if masked_crc(&record[..24]) != u32le(&record[24..]) {
        return Err(BlobError::Checksum);
    }
    if u64le(record) != key.len() as u64 || u64le(&record[8..]) != length {
        return Err(BlobError::BadRecord);
    }
    if u64le(&record[16..]) != 0 {
        return Err(BlobError::UnsupportedTtl);
    }
    if &file[key_offset..value_offset] != key {
        return Err(BlobError::WrongKey);
    }
    if masked_crc(&file[key_offset..end]) != u32le(&record[28..]) {
        return Err(BlobError::Checksum);
    }
    Ok(&file[value_offset..end])
}
