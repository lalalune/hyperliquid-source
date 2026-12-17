use bincode_fork::*;

pub struct Inner(pub [u8; 20]);

impl Decode for Inner {
    fn decode<R: Reader>(d: &mut DecoderImpl<R, Configuration>) -> Result<Self, DecodeError> {
        Ok(Inner(decode_u8_array::<20, _>(d)?))
    }
}

pub struct Addr(pub Inner);

impl Decode for Addr {
    fn decode<R: Reader>(d: &mut DecoderImpl<R, Configuration>) -> Result<Self, DecodeError> {
        Ok(Addr(Inner::decode(d)?))
    }
}

#[repr(C)]
pub struct S {
    pub a: Addr,
    pub n: u64,
}

impl Decode for S {
    #[inline(never)]
    fn decode<R: Reader>(d: &mut DecoderImpl<R, Configuration>) -> Result<Self, DecodeError> {
        let a = Addr::decode(d)?;
        let n = u64::decode(d)?;
        Ok(S { a, n })
    }
}

pub fn dg(d: &mut DecoderImpl<SliceReader<'_>, Configuration>) -> Result<S, DecodeError> {
    S::decode(d)
}
