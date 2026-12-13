//! The two 291-byte signature readers at 0x5821020 and 0x2cd7830 in node #115.
//! See RE-008-node115-consensus-signature-limbs for call boundaries and charge rules.

use crate::nested_certificate::sigmap::Signature;
pub use node115_u64_reader_state::Error as SignatureReadError;
use node115_u64_reader_state::Reader;

/// The active result and reader state on either exit, including partial reads.
#[derive(Debug, Eq, PartialEq)]
pub struct SignatureRead<'a> {
    pub result: Result<Signature, SignatureReadError>,
    pub remaining: &'a [u8],
    pub charged: u64,
}

/// Decode one signature from a larger input. Each group of four little-endian
/// limbs reserves 32 bytes before reading its first marker. The final byte is
/// untagged. Recovery-id and scalar validation happen during verification.
pub fn decode_signature_prefix(
    input: &[u8],
    limit: Option<u64>,
    charged: u64,
) -> SignatureRead<'_> {
    let mut words = Reader::new(input, limit, charged);
    let pair = words
        .read_four()
        .and_then(|r| words.read_four().map(|s| (r, s)));
    let mut charged = words.charged();
    let mut remaining = words.remaining();
    let result = pair.and_then(|(r, s)| {
        // At +0x8f the counter store precedes the limit test. Overflow
        // leaves the previous count intact. Neither failure consumes a byte.
        if let Some(limit) = limit {
            charged = charged.checked_add(1).ok_or(SignatureReadError::Limit)?;
            if charged > limit {
                return Err(SignatureReadError::Limit);
            }
        }
        let (&recovery, rest) = remaining
            .split_first()
            .ok_or(SignatureReadError::UnexpectedEnd { additional: 1 })?;
        remaining = rest;
        let mut signature = [0; 65];
        for (dest, value) in signature[..64]
            .chunks_exact_mut(8)
            .zip(r.into_iter().chain(s))
        {
            dest.copy_from_slice(&value.to_le_bytes());
        }
        signature[64] = recovery;
        Ok(signature)
    });
    SignatureRead {
        result,
        remaining,
        charged,
    }
}
