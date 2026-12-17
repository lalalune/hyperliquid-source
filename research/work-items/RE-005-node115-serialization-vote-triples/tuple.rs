impl Decode for [u64; 4] {
    #[inline(never)]
    fn decode<D: Decoder>(d: &mut D) -> Result<Self, DecodeError> {
        d.claim_container_read::<u64>(4)?;
        let mut words = [0; 4];
        for x in &mut words {
            d.unclaim_bytes_read(8);
            *x = Decode::decode(d)?;
        }
        Ok(words)
    }
}
impl<A: Decode, B: Decode, C: Decode> Decode for (A, B, C) {
    fn decode<D: Decoder>(d: &mut D) -> Result<Self, DecodeError> {
        Ok((A::decode(d)?, B::decode(d)?, C::decode(d)?))
    }
}
