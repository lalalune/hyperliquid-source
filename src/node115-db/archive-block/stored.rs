// #115 0x26985d0. The only observed error constructed here is tag 4.
// Its text includes the entire input. Keep it out of logs and RPC responses.
use crate::checked::CheckedArchiveRow;

#[derive(Debug, PartialEq, Eq)]
#[repr(u64)]
pub enum StoredDecodeError {
    Message(String) = 4,
}

#[inline(never)]
fn encoded_input(input: &[u8]) -> String {
    base64::encode(input)
}

/// Accept one complete MessagePack row. On failure the diagnostic encodes
/// the original slice, including any bytes the decoder did not consume.
#[inline(never)]
pub fn decode_stored(input: &[u8]) -> Result<CheckedArchiveRow, StoredDecodeError> {
    CheckedArchiveRow::decode(input)
        .map_err(|err| StoredDecodeError::Message(format!("{err}: {}", encoded_input(input))))
}
