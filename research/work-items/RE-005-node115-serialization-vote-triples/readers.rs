#![forbid(unsafe_code)]
use bincode_fork::*;
pub struct Signature(pub [u64; 4], pub [u64; 4], pub u8);
impl Decode for Signature {
    fn decode<D: Decoder>(d: &mut D) -> Result<Self, DecodeError> {
        let (x, y, z) = Decode::decode(d)?;
        Ok(Self(x, y, z))
    }
}
pub struct Timed(pub u64, pub Signature);
impl Decode for Timed {
    fn decode<D: Decoder>(d: &mut D) -> Result<Self, DecodeError> {
        Ok(Self(Decode::decode(d)?, Decode::decode(d)?))
    }
}
pub struct Address(pub [u8; 20]);
impl Decode for Address {
    #[inline(never)]
    fn decode<D: Decoder>(d: &mut D) -> Result<Self, DecodeError> {
        d.claim_bytes_read(20)?;
        let mut b = [0; 20];
        d.reader().read(&mut b)?;
        Ok(Self(b))
    }
}
pub struct Addr(pub Address);
impl Decode for Addr {
    fn decode<D: Decoder>(d: &mut D) -> Result<Self, DecodeError> {
        Ok(Self(Decode::decode(d)?))
    }
}
fn main() {
    std::hint::black_box((
        Signature::decode::<DecoderImpl<SliceReader, Configuration>> as *const (),
        Timed::decode::<DecoderImpl<SliceReader, Configuration>> as *const (),
        <(Addr, Signature)>::decode::<DecoderImpl<SliceReader, Configuration>> as *const (),
    ));
}
