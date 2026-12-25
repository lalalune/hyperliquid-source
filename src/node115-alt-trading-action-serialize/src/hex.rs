//! Hexadecimal text writers.
//!
//! The target formats these into a stack buffer through one shared, non-generic writer
//! taking `(buffer, bytes, skip_leading_zero)` and then writes the text as a string.
//! `primitive-types` has the same shape but is not in the offline registry, so this is an
//! independent implementation of that interface.
use serde::Serializer;

/// Writes `0x` and the digits of `bytes` into `out`, returning the text written.
/// With `skip_leading_zero`, a zero high nibble of the first byte is dropped.
///
/// # Panics
/// Requires space for the prefix and two digits per input byte, even when
/// skipping a digit. Empty input panics after writing the prefix.
pub fn to_hex_raw<'a>(out: &'a mut [u8], bytes: &[u8], skip_leading_zero: bool) -> &'a str {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    assert!(
        out.len() > 1 + 2 * bytes.len(),
        "assertion failed: v.len() > 1 + bytes.len() * 2"
    );
    out[0] = b'0';
    out[1] = b'x';
    let first = bytes[0];
    let mut end = 2;
    if !skip_leading_zero || first >= 16 {
        out[end] = DIGITS[usize::from(first >> 4)];
        end += 1;
    }
    out[end] = DIGITS[usize::from(first & 15)];
    end += 1;
    for byte in &bytes[1..] {
        out[end] = DIGITS[usize::from(byte >> 4)];
        end += 1;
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

/// const-hex's encoder. The target's release of it compiles to a larger body that is never
/// inlined, so it is kept out of line here.
#[inline(never)]
fn encode<T: AsRef<[u8]>>(bytes: T) -> String {
    const_hex::encode_prefixed(bytes)
}

/// Writes a byte string through an allocated text, as const-hex does.
#[inline]
pub fn serialize_text<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(&encode(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::panic::{catch_unwind, AssertUnwindSafe};

    #[test]
    fn short_buffers_fail_before_any_write_even_if_digits_would_fit() {
        for (input, len, skip) in [(&[0x0a][..], 3, true), (&[0xff], 3, false), (&[], 1, false)] {
            let mut out = vec![0xcc; len];
            let failure = catch_unwind(AssertUnwindSafe(|| {
                to_hex_raw(&mut out, input, skip);
            }));
            assert_eq!(out, vec![0xcc; len]);
            assert!(failure.is_err());
        }
    }

    #[test]
    fn empty_raw_input_fails_after_prefix_but_wrappers_handle_zero() {
        let mut out = [0xcc; 3];
        let failure = catch_unwind(AssertUnwindSafe(|| {
            to_hex_raw(&mut out, &[], false);
        }));
        assert_eq!(&out, b"0x\xcc");
        assert!(failure.is_err());
        let mut json = Vec::new();
        serialize_raw(&mut [], &[], &mut serde_json::Serializer::new(&mut json)).unwrap();
        assert_eq!(json, br#""0x""#);
        json.clear();
        serialize_uint(
            &mut [],
            &[0; 32],
            &mut serde_json::Serializer::new(&mut json),
        )
        .unwrap();
        assert_eq!(json, br#""0x0""#);
    }

    #[test]
    fn exact_capacity_drops_only_the_first_high_zero_nibble() {
        for first in 0..=u8::MAX {
            let mut out = [0xcc; 8];
            let input = [first, 0, 0xab];
            assert_eq!(
                to_hex_raw(&mut out, &input, true),
                format!("0x{first:x}00ab")
            );
            if first < 16 {
                assert_eq!(out[7], 0xcc);
            }
            assert_eq!(
                to_hex_raw(&mut out, &input, false),
                format!("0x{first:02x}00ab")
            );
        }
        assert_eq!(to_hex_raw(&mut [0; 4], &[0], true), "0x0");
        assert_eq!(to_hex_raw(&mut [0; 6], &[1, 2], true), "0x102");
    }
}
