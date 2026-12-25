//! The byte visitor reached after the reader has supplied a complete payload.
//! Only the invalid-length branch allocates. Its message follows the #115
//! format descriptors. The local diagnostic is not a native error ABI.
extern crate alloc;

use alloc::string::String;
use core::fmt::{self, Display};

struct Word;

impl Display for Word {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        const BITS: usize = 256;
        write!(f, "{} bits of binary data in big endian order", BITS)
    }
}

#[derive(Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Diagnostic {
    MissingMarker = 0,
    Read(ReadFailure) = 1,
    InvalidLength(String) = 6,
}

impl Diagnostic {
    /// Inner message where the selected reader supplies explicit text.
    /// The short-payload path stores a packed error instead of a string.
    pub fn message(&self) -> Option<&str> {
        match self {
            Self::MissingMarker | Self::Read(ReadFailure::Length) => {
                Some("failed to fill whole buffer")
            }
            Self::Read(ReadFailure::Payload) => None,
            Self::InvalidLength(message) => Some(message),
        }
    }
}

/// The native read errors have distinct payloads. Keep the distinction
/// without exposing a relocated pointer as a Rust error value.
#[derive(Debug, PartialEq, Eq)]
pub enum ReadFailure {
    Length,
    Payload,
}

#[doc(hidden)]
#[inline(never)]
pub fn render(args: fmt::Arguments<'_>) -> Diagnostic {
    Diagnostic::InvalidLength(alloc::fmt::format(args))
}

#[doc(hidden)]
#[cold]
#[inline(never)]
pub fn invalid_length(n: usize, expected: &dyn Display) -> Diagnostic {
    render(format_args!("invalid length {n}, expected {expected}"))
}

/// Convert a complete byte payload, retaining the expected-width diagnostic.
#[inline(never)]
pub fn visit_word(data: &[u8]) -> Result<[u64; 4], Diagnostic> {
    let Ok(bytes) = <&[u8; 32]>::try_from(data) else {
        let word = Word;
        return Err(invalid_length(data.len(), &word));
    };
    Ok(core::array::from_fn(|i| {
        let start = (3 - i) * 8;
        u64::from_be_bytes(bytes[start..start + 8].try_into().unwrap())
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn complete_payload_lengths() {
        for n in [0, 1, 31, 33, 255, 256, 257] {
            let result = visit_word(&[0xff; 257][..n]);
            assert_eq!(
                result,
                Err(Diagnostic::InvalidLength(alloc::format!(
                    "invalid length {n}, expected 256 bits of binary data in big endian order"
                )))
            );
        }
    }

    #[test]
    fn one_bit_at_each_position() {
        for bit in 0..256 {
            let mut data = [0u8; 32];
            data[31 - bit / 8] = 1 << (bit % 8);
            let mut limbs = [0; 4];
            limbs[bit / 64] = 1 << (bit % 64);
            assert_eq!(visit_word(&data), Ok(limbs));
        }
    }
}
