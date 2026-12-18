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

impl Decode for [u64; 4] {
    #[inline(never)]
    fn decode<D: Decoder>(d: &mut D) -> Result<[u64; 4], DecodeError> {
        if let Err(error) = d.claim_bytes_read(32) {
            return Err(error);
        }

        let mut words = (0..4usize).map(|i| {
            // The first refund folds into the just-completed limit check.
            // The next three reload the mode after each mutable scalar read.
            if i == 0 {
                d.refund_first(8);
            } else {
                d.unclaim_bytes_read(8);
            }
            u64::decode(d)
        });
        collect_into_array(&mut words).unwrap()
    }
}
impl<A: Decode, B: Decode, C: Decode> Decode for (A, B, C) {
    fn decode<D: Decoder>(d: &mut D) -> Result<Self, DecodeError> {
        Ok((A::decode(d)?, B::decode(d)?, C::decode(d)?))
    }
}

// Keep the short-input path in the library for downstream decoders.
pub fn scalar(r: &mut SliceReader) -> Result<u64, DecodeError> {
    varint_decode_u64_slow(r, Endian::Little)
}
