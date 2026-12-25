use super::{decode_hex, DecodeError};

/// Project the #115 decoder's writes into a caller-supplied result slot.
/// On success keep the returned Vec alive and unchanged while inspecting the
/// recorded address. The slot is diagnostic data and never owns the allocation.
/// Odd length leaves the last twelve bytes of the original slot intact.
pub fn decode_into(input: &[u8], slot: &mut [u8; 24]) -> Result<Vec<u8>, DecodeError> {
    let result = decode_hex(input);
    match &result {
        Ok(bytes) => {
            let len = bytes.len() as u64;
            let address = if bytes.is_empty() {
                1
            } else {
                bytes.as_ptr() as u64
            };
            slot[..8].copy_from_slice(&len.to_le_bytes());
            slot[8..16].copy_from_slice(&address.to_le_bytes());
            slot[16..].copy_from_slice(&len.to_le_bytes());
        }
        Err(error) => {
            slot[..8].copy_from_slice(&i64::MIN.to_le_bytes());
            match error {
                DecodeError::OddLength => slot[8..12].copy_from_slice(&1u32.to_le_bytes()),
                DecodeError::InvalidByte { byte, index } => {
                    slot[8..12].fill(0);
                    slot[12..16].copy_from_slice(&u32::from(*byte).to_le_bytes());
                    slot[16..].copy_from_slice(&(*index as u64).to_le_bytes());
                }
            }
        }
    }
    result
}
