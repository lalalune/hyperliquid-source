//! Quoted first field of a nonce tuple, from the current input position.
use super::{decode_key, Error};
use alloc::vec::Vec;
use node115_json_string_scanner::{scan, Output};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldError {
    Exhausted,
    ExpectedQuote,
    String(u64),
    Conversion(Error),
}

/// Consume leading JSON whitespace and one quoted key. Leave the separator
/// untouched. For a non-string, stop before the native type-error helper.
/// The caller may reuse scratch across fields. The cursor must be in bounds.
pub fn read_key(
    input: &[u8],
    cursor: &mut usize,
    scratch: &mut Vec<u8>,
) -> Result<[u8; 20], FieldError> {
    while matches!(input.get(*cursor), Some(b' ' | b'\t' | b'\r' | b'\n')) {
        *cursor += 1;
    }
    match input.get(*cursor) {
        None => return Err(FieldError::Exhausted),
        Some(b'"') => *cursor += 1,
        _ => return Err(FieldError::ExpectedQuote),
    }
    scratch.clear();
    let (Output::Borrowed(bytes) | Output::Scratch(bytes)) =
        scan(input, cursor, scratch).map_err(|err| FieldError::String(err.code))?;
    decode_key(bytes).map_err(FieldError::Conversion)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lead_byte_dispatch() {
        for lead in 0..=255u8 {
            let mut scratch = Vec::from([7]);
            let mut pos = 1;
            let result = read_key(&[0, lead], &mut pos, &mut scratch);
            let (expected, stop, saved): (_, _, &[u8]) = match lead {
                9 | 10 | 13 | 32 => (FieldError::Exhausted, 2, &[7]),
                34 => (FieldError::String(4), 2, &[]),
                _ => (FieldError::ExpectedQuote, 1, &[7]),
            };
            assert_eq!(
                (result, pos, scratch.as_slice()),
                (Err(expected), stop, saved)
            );
        }
    }

    #[test]
    fn decoded_width_and_scratch_reuse() {
        let input = b" \t\r\n\"0\\u0078a\\tb1234567890123456789012345678901234567\", \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"]";
        let mut pos = 0;
        let mut scratch = Vec::from([255; 70]);
        let key = read_key(input, &mut pos, &mut scratch).unwrap();
        assert_eq!(scratch.len(), 42);
        assert_eq!(&key[..3], &[0xab, 0x12, 0x34]);
        assert_eq!(&key[18..], &[0x56, 0]);
        assert_eq!(input[pos], b',');
        pos += 1;
        assert_eq!(read_key(input, &mut pos, &mut scratch), Ok([0xaa; 20]));
        assert_eq!(&input[pos..], b"]");
        assert!(scratch.is_empty());
    }

    #[test]
    fn string_errors_precede_width_and_raw_bytes_reach_conversion() {
        use FieldError::*;
        for (input, expected, stop) in [
            (&b"\"\\uDC00\""[..], String(20), 7),
            (b"\"a\n\"", String(16), 3),
            (
                b"\"\xff\",",
                Conversion(Error::Length { payload_bytes: 1 }),
                3,
            ),
            (
                b"\"0\\u0078\\u0061\xff00000000000000000000000000000000000000\",",
                Conversion(Error::InvalidByte {
                    index: 3,
                    byte: 255,
                }),
                54,
            ),
        ] {
            let mut pos = 0;
            assert_eq!(read_key(input, &mut pos, &mut Vec::new()), Err(expected));
            assert_eq!(pos, stop);
        }
    }
}
