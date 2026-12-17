pub fn scalar32(r: &mut SliceReader) -> Result<u32, DecodeError> {
    varint_decode_u32_slow(r, Endian::Little)
}
pub struct RawSignature {
    pub r: [u64; 4],
    pub s: [u64; 4],
    pub v: u8,
}
impl Decode for RawSignature {
    #[inline(never)]
    fn decode<D: Decoder>(d: &mut D) -> Result<Self, DecodeError> {
        Ok(Self {
            r: Decode::decode(d)?,
            s: Decode::decode(d)?,
            v: Decode::decode(d)?,
        })
    }
}
