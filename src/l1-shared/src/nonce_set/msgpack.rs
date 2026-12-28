//! Slice reader for the three #115 MessagePack NonceSetDe copies.
//! See RE-010-node115-l1-shared-nonce-set-byte-matches/decode.py.

use super::{NonceInvariantError, NonceRing};

/// Logical failures. The target panics on a complete, unordered ring.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NonceDecodeError {
    InvalidEncoding,
    Order(NonceInvariantError),
}

fn take(input: &mut &[u8], width: usize) -> Option<u64> {
    let (bytes, tail) = input.split_at_checked(width)?;
    *input = tail;
    let mut word = [0; 8];
    word[8 - width..].copy_from_slice(bytes);
    Some(u64::from_be_bytes(word))
}

fn count(input: &mut &[u8]) -> Option<usize> {
    match take(input, 1)? {
        marker @ 0x90..=0x9f => Some((marker & 15) as usize),
        0xdc => Some(take(input, 2)? as usize),
        0xdd => Some(take(input, 4)? as usize),
        // A binary object can end the sequence immediately, but its bytes
        // cannot supply individual nonce values.
        marker @ 0xc4..=0xc6 => (take(input, 1 << (marker - 0xc4))? == 0).then_some(0),
        _ => None,
    }
}

fn nonce(input: &mut &[u8]) -> Option<u64> {
    match take(input, 1)? {
        n @ 0..=127 => Some(n),
        marker @ 0xcc..=0xcf => take(input, 1 << (marker - 0xcc)),
        marker @ 0xd0..=0xd3 if *input.first()? < 128 => take(input, 1 << (marker - 0xd0)),
        _ => None,
    }
}

impl NonceRing {
    /// Decode one ring with an empty marker cache and the default depth.
    /// Return its byte length so callers can continue with the next value.
    pub fn read_msgpack(input: &[u8]) -> Result<(Self, usize), NonceDecodeError> {
        use NonceDecodeError::{InvalidEncoding, Order};
        let mut rest = input;
        let len = count(&mut rest).ok_or(InvalidEncoding)?;
        if len > rest.len() {
            return Err(InvalidEncoding);
        }
        // Decode the entire sequence before applying the order invariant.
        let mut values = Vec::new();
        for _ in 0..len {
            values.push(nonce(&mut rest).ok_or(InvalidEncoding)?);
        }
        let ring = Self::from_deserialized(values).map_err(Order)?;
        Ok((ring, input.len() - rest.len()))
    }
}
