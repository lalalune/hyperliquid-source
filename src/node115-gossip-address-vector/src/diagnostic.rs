//! Detailed error projection for the #115 Gossip vector decoder.
use node115_gossip_address_vector::{Error, Outcome, decode_prefix};

/// Return the normal decoder outcome and the active byte of native error 8.
/// #115 commits the cursor immediately after the flag, before rejecting it.
/// Derive the index from the actual suffix so nonminimal widths and earlier
/// rows do not require a second parser.
pub fn decode_detailed(
    input: &[u8],
    limit: Option<u64>,
    charged: u64,
) -> (Outcome<'_>, Option<u8>) {
    let outcome = decode_prefix(input, limit, charged);
    let invalid_bool = match &outcome.result {
        Err(Error::InvalidBool) => {
            let consumed = input.len() - outcome.remaining.len();
            Some(
                *input[..consumed]
                    .last()
                    .expect("InvalidBool consumes its byte"),
            )
        }
        _ => None,
    };
    (outcome, invalid_bool)
}
