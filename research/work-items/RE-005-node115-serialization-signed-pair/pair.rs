pub struct Envelope<S, T> {
    pub sig: S,
    pub payload: T,
}
impl<S: Decode, T: Decode> Decode for Envelope<S, T> {
    fn decode<D: Decoder>(d: &mut D) -> Result<Self, DecodeError> {
        Ok(Self {
            sig: Decode::decode(d)?,
            payload: Decode::decode(d)?,
        })
    }
}
use bincode_fork::*;
type Address = [u8; 20];
pub struct Pair(AddressKey, AddressKey, u32, u64);
mod key {
    use super::*;
    mod bytes {
        use super::*;
        pub struct AddressBytes(pub Address);
        impl Decode for AddressBytes {
            fn decode<D: Decoder>(d: &mut D) -> Result<Self, DecodeError> {
                Ok(Self(Decode::decode(d)?))
            }
        }
    }
    use bytes::*;
    pub struct AddressKey(pub AddressBytes);
    impl Decode for AddressKey {
        fn decode<D: Decoder>(d: &mut D) -> Result<Self, DecodeError> {
            Ok(Self(Decode::decode(d)?))
        }
    }
}
use key::*;
impl Decode for Pair {
    fn decode<D: Decoder>(d: &mut D) -> Result<Self, DecodeError> {
        Ok(Self(
            Decode::decode(d)?,
            Decode::decode(d)?,
            Decode::decode(d)?,
            Decode::decode(d)?,
        ))
    }
}
mod sig {
    use super::*;
    pub struct BlockSignature {
        pub r: [u64; 4],
        pub s: [u64; 4],
        pub v: u8,
    }
    impl Decode for BlockSignature {
        fn decode<D: Decoder>(d: &mut D) -> Result<Self, DecodeError> {
            let x = RawSignature::decode(d)?;
            Ok(Self {
                r: x.r,
                s: x.s,
                v: x.v,
            })
        }
    }
}
use sig::*;
type Two = Envelope<BlockSignature, Pair>;
#[inline(never)]
pub fn pair<D: Decoder>(d: &mut D) -> Result<Two, DecodeError> {
    Ok(Two::decode(d)?)
}
fn main() {
    std::hint::black_box(pair::<DecoderImpl<SliceReader, Configuration>> as *const ());
}
