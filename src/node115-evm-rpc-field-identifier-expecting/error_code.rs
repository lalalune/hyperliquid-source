//! Buffered JSON-RPC error code conversion, node #115 0x1705900..0x17059d4.
#![forbid(unsafe_code)]

#[derive(Debug, PartialEq, Eq)]
pub enum Rejection {
    InvalidType,
    Unsigned(u64),
    Signed(i64),
}

/// The first 16 bytes of a buffered value contain all numeric payloads.
/// Non-integer input is left to the caller's type diagnostic.
pub fn decode_code(slot: &[u8; 16]) -> Result<i32, Rejection> {
    let short = || u16::from_le_bytes(slot[2..4].try_into().unwrap());
    let word = || u32::from_le_bytes(slot[4..8].try_into().unwrap());
    let wide = || u64::from_le_bytes(slot[8..].try_into().unwrap());
    match slot[0] {
        1 => Ok(slot[1].into()),
        2 => Ok(short().into()),
        3 | 4 => {
            let n = if slot[0] == 3 {
                u64::from(word())
            } else {
                wide()
            };
            i32::try_from(n).map_err(|_| Rejection::Unsigned(n))
        }
        5 => Ok((slot[1] as i8).into()),
        6 => Ok((short() as i16).into()),
        7 => Ok(word() as i32),
        8 => {
            let n = wide() as i64;
            i32::try_from(n).map_err(|_| Rejection::Signed(n))
        }
        _ => Err(Rejection::InvalidType),
    }
}
