//! Hexadecimal text writers.
//!
//! The target formats these into a stack buffer through one shared, non-generic writer
//! taking `(buffer, bytes, skip_leading_zero)` and then writes the text as a string.
//! `primitive-types` has the same shape but is not in the offline registry, so this is an
//! independent implementation of that interface.
use serde::Serializer;

/// Writes `0x` and the digits of `bytes` into `out`, returning the text written.
/// With `skip_leading_zero`, a zero high nibble of the first byte is dropped.
pub fn to_hex_raw<'a>(out: &'a mut [u8], bytes: &[u8], skip_leading_zero: bool) -> &'a str {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    out[0] = b'0';
    out[1] = b'x';
    let mut end = 2;
    for (index, byte) in bytes.iter().enumerate() {
        if index != 0 || !skip_leading_zero || byte >> 4 != 0 {
            out[end] = DIGITS[usize::from(byte >> 4)];
            end += 1;
        }
        out[end] = DIGITS[usize::from(byte & 15)];
        end += 1;
    }
    std::str::from_utf8(&out[..end]).expect("hexadecimal digits are ASCII")
}

/// Writes a fixed or variable byte string.
pub fn serialize_raw<S: Serializer>(
    text: &mut [u8],
    bytes: &[u8],
    serializer: S,
) -> Result<S::Ok, S::Error> {
    if bytes.is_empty() {
        serializer.serialize_str("0x")
    } else {
        serializer.serialize_str(to_hex_raw(text, bytes, false))
    }
}

/// Writes a big-endian integer without leading zeros.
pub fn serialize_uint<S: Serializer>(
    text: &mut [u8],
    bytes: &[u8],
    serializer: S,
) -> Result<S::Ok, S::Error> {
    let zeros = bytes.iter().take_while(|byte| **byte == 0).count();
    let bytes = &bytes[zeros..];
    if bytes.is_empty() {
        serializer.serialize_str("0x0")
    } else {
        serializer.serialize_str(to_hex_raw(text, bytes, true))
    }
}

pub fn serialize_bytes<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
    let mut text = vec![0; 2 + 2 * bytes.len()];
    serialize_raw(&mut text, bytes, serializer)
}
