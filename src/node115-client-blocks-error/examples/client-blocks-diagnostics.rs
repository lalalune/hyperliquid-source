//! Offline diagnostic probe. Each line is a decimal limit followed by decimal
//! payload bytes. Output ends with consumed bytes and logical charge.
use node115_client_blocks_error::{Error, ReadError, decode_prefix};
use std::io::{self, BufRead};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    for line in io::stdin().lock().lines() {
        let line = line?;
        let mut values = line.split_whitespace();
        let limit = values.next().ok_or("missing limit")?.parse()?;
        let input: Vec<u8> = values.map(str::parse).collect::<Result<_, _>>()?;
        let out = decode_prefix(&input, Some(limit), 0);
        match out.result {
            Ok(v) => print!("ok {}", v.index),
            Err(e) => print!("{}", Diagnostic(e)),
        }
        println!(" | {} {}", input.len() - out.remaining.len(), out.charged);
    }
    Ok(())
}

struct Diagnostic(Error);

/// Render the active DecodeError fields selected by the #115 debug formatter.
/// The payload API keeps its own structural Debug and raw integer tags.
impl core::fmt::Display for Diagnostic {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.0 {
            Error::Read(ReadError::Limit) => f.write_str("LimitExceeded"),
            Error::Read(ReadError::UnexpectedEnd { additional }) => f
                .debug_struct("UnexpectedEnd")
                .field("additional", &additional)
                .finish(),
            Error::Read(ReadError::Invalid {
                expected_raw,
                found_raw,
            }) => f
                .debug_struct("InvalidIntegerType")
                .field("expected", &IntegerName(expected_raw))
                .field("found", &IntegerName(found_raw))
                .finish(),
            Error::InvalidVariant { index } => f
                .debug_struct("UnexpectedVariant")
                .field("type_name", &"ClientBlocksError")
                .field("allowed", &AllowedIndices)
                .field("found", &index)
                .finish(),
        }
    }
}

struct AllowedIndices;

impl core::fmt::Debug for AllowedIndices {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Range")
            .field("min", &0u32)
            .field("max", &6u32)
            .finish()
    }
}

struct IntegerName(u8);

impl core::fmt::Debug for IntegerName {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.0 {
            2 => f.write_str("U32"),
            3 => f.write_str("U64"),
            4 => f.write_str("U128"),
            12 => f.write_str("Reserved"),
            // Public ReadError can also be constructed outside this decoder.
            raw => raw.fmt(f),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invalid_second_field_changes_at_nine_remaining_bytes() {
        let bytes = [6, 42, 254, 0, 0, 0, 0, 0, 0, 0, 0];
        for (len, consumed, expected) in [(10, 3, "U64"), (11, 2, "U32")] {
            let out = decode_prefix(&bytes[..len], Some(20), 0);
            assert_eq!(out.remaining, &bytes[consumed..len]);
            assert_eq!(out.charged, 20);
            assert_eq!(
                Diagnostic(out.result.unwrap_err()).to_string(),
                format!("InvalidIntegerType {{ expected: {expected}, found: U128 }}")
            );
        }
    }

    #[test]
    fn variant_diagnostic_requires_a_complete_tag() {
        let bytes = [252, 255, 255, 255, 255];
        for (len, limit, message) in [
            (5, 3, "LimitExceeded"),
            (4, 4, "UnexpectedEnd { additional: 1 }"),
            (
                5,
                4,
                "UnexpectedVariant { type_name: \"ClientBlocksError\", allowed: Range { min: 0, max: 6 }, found: 4294967295 }",
            ),
        ] {
            let out = decode_prefix(&bytes[..len], Some(limit), 0);
            assert_eq!(Diagnostic(out.result.unwrap_err()).to_string(), message);
        }
    }
}
