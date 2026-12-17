//! Framing of complete ordinary (uncompressed, non-recycled) RocksDB WALs.

const BLOCK_SIZE: usize = 32_768;
const HEADER_SIZE: usize = 7;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WalError {
    IncompleteHeader,
    InvalidPadding,
    IncompleteFragment,
    Checksum,
    UnsupportedRecordType(u8),
    FragmentOrder,
}

fn masked_crc32c(kind_and_payload: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &byte in kind_and_payload {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let polynomial = 0x82f6_3b78 & 0u32.wrapping_sub(crc & 1);
            crc = (crc >> 1) ^ polynomial;
        }
    }
    (!crc).rotate_right(15).wrapping_add(0xa282_ead8)
}

/// Check physical fragment checksums and return complete logical records in order.
/// Inputs ending in a torn header, fragment or logical record are errors.
pub fn ordinary_wal_records(file: &[u8]) -> Result<Vec<Vec<u8>>, WalError> {
    let mut records = Vec::new();
    let mut partial: Option<Vec<u8>> = None;
    for block in file.chunks(BLOCK_SIZE) {
        let mut rest = block;
        while !rest.is_empty() {
            if rest.len() < HEADER_SIZE {
                if block.len() != BLOCK_SIZE {
                    return Err(WalError::IncompleteHeader);
                }
                if rest.iter().any(|&byte| byte != 0) {
                    return Err(WalError::InvalidPadding);
                }
                break;
            }
            let length = usize::from(u16::from_le_bytes([rest[4], rest[5]]));
            let kind = rest[6];
            if !(1..=4).contains(&kind) {
                return Err(WalError::UnsupportedRecordType(kind));
            }
            let end = HEADER_SIZE + length;
            let frame = rest.get(..end).ok_or(WalError::IncompleteFragment)?;
            let checksum = u32::from_le_bytes([frame[0], frame[1], frame[2], frame[3]]);
            if masked_crc32c(&frame[6..]) != checksum {
                return Err(WalError::Checksum);
            }
            let payload = &frame[HEADER_SIZE..];
            match (kind, partial.as_mut()) {
                (1, None) => records.push(payload.to_vec()),
                (2, None) => partial = Some(payload.to_vec()),
                (3, Some(current)) => current.extend_from_slice(payload),
                (4, Some(_)) => {
                    let mut record = partial.take().expect("LAST follows FIRST");
                    record.extend_from_slice(payload);
                    records.push(record);
                }
                _ => return Err(WalError::FragmentOrder),
            }
            rest = &rest[end..];
        }
    }
    if partial.is_some() {
        return Err(WalError::IncompleteFragment);
    }
    Ok(records)
}
