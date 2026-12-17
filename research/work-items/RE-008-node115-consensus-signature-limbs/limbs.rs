//! RE-008, the two node #115 signature limb readers. The decoder and error
//! types are supplied by the pinned RE-005 comparison crate.
#![deny(unsafe_code)]

use bincode_fork::{Configuration, Decode, DecodeError, DecoderImpl, SliceReader};

type Decoder<'a> = DecoderImpl<SliceReader<'a>, Configuration>;

// Compile the unchanged MIT-licensed collector separately for the second form.
#[cfg(upstream)]
use collector::collect_into_array;

#[cfg(not(upstream))]
fn collect_into_array(
    iter: &mut impl Iterator<Item = Result<u64, DecodeError>>,
) -> Option<Result<[u64; 4], DecodeError>> {
    let mut out = [0; 4];
    let mut n = 0;
    while let Some(next) = iter.next() {
        match next {
            Ok(word) => out[n] = word,
            Err(error) => return Some(Err(error)),
        }
        n += 1;
        if n == 4 {
            return Some(Ok(out));
        }
    }
    None
}

#[inline(never)]
fn limbs(d: &mut Decoder<'_>) -> Result<[u64; 4], DecodeError> {
    #[cfg(not(upstream))]
    if let Err(error) = d.claim_bytes_read(32) {
        return Err(error);
    }
    #[cfg(upstream)]
    d.claim_bytes_read(32)?;

    let mut words = (0..4usize).map(|i| {
        // The first refund folds into the just-completed limit check.
        // The next three reload the mode after each mutable scalar read.
        if i == 0 {
            if let Some(_) = d.config.limit() {
                d.bytes_read -= 8;
            }
        } else if d.config.limit().is_some() {
            d.bytes_read -= 8;
        }
        u64::decode(d)
    });
    collect_into_array(&mut words).unwrap()
}

pub fn decode(d: &mut Decoder<'_>) -> Result<[u64; 4], DecodeError> {
    limbs(d)
}
