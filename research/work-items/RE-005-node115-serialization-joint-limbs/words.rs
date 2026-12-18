impl<R: Reader> DecoderImpl<R, Configuration> {
    #[inline]
    fn unclaim_bytes_read(&mut self, n: usize) {
        if self.config.limit().is_some() {
            self.bytes_read -= n;
        }
    }
}

impl Decode for [u64; 4] {
    #[inline(never)]
    fn decode<R: Reader>(d: &mut DecoderImpl<R, Configuration>) -> Result<Self, DecodeError> {
        d.claim_bytes_read(32)?;
        let mut words = (0..4usize).map(|i| {
            // The first refund can use the mode from the claim.
            // Each subsequent refund follows a mutable decoder call.
            if i == 0 {
                if let Some(_) = d.config.limit() {
                    d.bytes_read -= 8;
                }
            } else {
                d.unclaim_bytes_read(8);
            }
            u64::decode(d)
        });
        collect_into_array(&mut words).unwrap()
    }
}
