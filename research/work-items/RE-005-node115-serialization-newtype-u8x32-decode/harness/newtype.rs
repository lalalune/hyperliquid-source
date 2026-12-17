#![forbid(unsafe_code)]
use bincode_fork::*;

pub struct G([u8; 32]);

impl Decode for G {
    fn decode<R: Reader>(d: &mut DecoderImpl<R, Configuration>) -> Result<Self, DecodeError> {
        Ok(G(decode_u8_array::<32, _>(d)?))
    }
}

pub fn dg(d: &mut DecoderImpl<SliceReader<'_>, Configuration>) -> Result<G, DecodeError> {
    G::decode(d)
}

pub fn zz_after(d: &mut DecoderImpl<SliceReader<'_>, Configuration>) -> Result<u8, DecodeError> {
    u8::decode(d)
}
