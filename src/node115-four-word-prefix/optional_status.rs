#![no_std]
//! Response arm 2 at node #115 VA 0x2e466ef, after discriminant decoding.
use node115_four_word_prefix::{Decoder, Error, Fields};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StatusError {
    MarkerLimit,
    MissingMarker,
    Presence { found_raw: u8 },
    Payload(Error),
}

/// Pass the post-discriminant slice and charge. Both advance even on
/// some failures. A present status can itself have an absent fifth word.
pub fn decode_optional_status(
    input: &mut &[u8],
    limit: Option<u64>,
    charged: &mut u64,
) -> Result<Option<Fields>, StatusError> {
    if let Some(max) = limit {
        *charged = charged.checked_add(1).ok_or(StatusError::MarkerLimit)?;
        if *charged > max {
            return Err(StatusError::MarkerLimit);
        }
    }
    let (&marker, rest) = input.split_first().ok_or(StatusError::MissingMarker)?;
    *input = rest;
    match marker {
        0 => Ok(None),
        1 => {
            let mut decoder = Decoder::new(rest, limit, *charged);
            let result = decoder.decode();
            *input = decoder.remaining();
            *charged = decoder.charged();
            result.map(Some).map_err(StatusError::Payload)
        }
        found_raw => Err(StatusError::Presence { found_raw }),
    }
}
