//! List framing at #115 VA 0x2986c90. Uses only core and the flag-pair crate.
use node115_rlp_flag_pair::{DecodeError, FlagPair, Reader};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ListError {
    Decode(DecodeError),
    /// Native code 8, followed by declared and consumed payload lengths.
    Length {
        expected: usize,
        actual: usize,
    },
}

fn fail<T>(code: u8) -> Result<T, DecodeError> {
    Err(DecodeError { code })
}

fn long_length(input: &mut &[u8], prefix: u8) -> Result<usize, DecodeError> {
    let width = usize::from(if prefix < 0xc0 {
        prefix - 0xb7
    } else {
        prefix - 0xf7
    });
    if input.len() < width {
        return fail(2);
    }
    let encoded = &input[..width];
    *input = &input[width..];
    if encoded[0] == 0 {
        return fail(1);
    }
    let mut length = 0u64;
    for byte in encoded {
        length = (length << 8) | u64::from(*byte);
    }
    if length < 56 {
        return fail(4);
    }
    if length > input.len() as u64 {
        return fail(2);
    }
    Ok(length as usize)
}

// Caller 0x2986c90 validates the header before requiring list kind.
// A direct byte has no header and remains unread on a kind error.
fn list_length(input: &mut &[u8]) -> Result<usize, DecodeError> {
    let Some(&prefix) = input.first() else {
        return fail(2);
    };
    if prefix < 0x80 {
        return fail(6);
    }
    *input = &input[1..];
    let length = match prefix {
        0xb8..=0xbf | 0xf8..=0xff => long_length(input, prefix)?,
        _ => usize::from(prefix & 0x3f),
    };
    if length > input.len() {
        return fail(2);
    }
    if prefix == 0x81 && input[0] < 0x80 {
        return fail(3);
    }
    if prefix < 0xc0 {
        return fail(6);
    }
    Ok(length)
}

/// Decode caller A's list framing with its earlier fields supplied by
/// the caller. Both decoders see the full tail, even beyond the declared
/// list. Only successful fields reach the final length comparison.
pub fn read_flag_pair_list<T>(
    input: &mut &[u8],
    fields: impl FnOnce(&mut Reader<'_>) -> Result<T, DecodeError>,
) -> Result<(T, FlagPair), ListError> {
    let expected = list_length(input).map_err(ListError::Decode)?;
    let mut body = Reader::new(input);
    let result =
        fields(&mut body).and_then(|value| body.read_flag_pair().map(|pair| (value, pair)));
    *input = body.remaining();
    let decoded = result.map_err(ListError::Decode)?;
    let actual = body.consumed();
    if actual != expected {
        return Err(ListError::Length { expected, actual });
    }
    Ok(decoded)
}
