#![forbid(unsafe_code)]
use bincode_fork::*;
pub struct GreetingSignature {
    pub first: [u64; 4],
    pub second: [u64; 4],
    pub recovery: u8,
}
impl Decode for GreetingSignature {
    fn decode<D: Decoder>(d: &mut D) -> Result<Self, DecodeError> {
        let (first, second, recovery) = Decode::decode(d)?;
        Ok(Self {
            first,
            second,
            recovery,
        })
    }
}
fn main() {
    std::hint::black_box(u64::decode::<DecoderImpl<SliceReader, Configuration>> as *const ());
    std::hint::black_box(
        GreetingSignature::decode::<DecoderImpl<SliceReader, Configuration>> as *const (),
    );
}
