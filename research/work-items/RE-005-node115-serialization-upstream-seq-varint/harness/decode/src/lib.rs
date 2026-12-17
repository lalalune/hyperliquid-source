//! Instantiates upstream `varint_decode_i64` for a slice reader with the byte order left as an argument.
use bincode::{config::Endianness, de::read::SliceReader, error::DecodeError};

#[no_mangle]
pub fn signed(r: &mut SliceReader<'_>, e: Endianness) -> Result<i64, DecodeError> {
    bincode::varint::varint_decode_i64(r, e)
}
