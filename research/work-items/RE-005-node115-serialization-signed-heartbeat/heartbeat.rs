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
use std::collections::{BTreeMap, BTreeSet, VecDeque};
type Address = [u8; 20];
pub enum Map<T> {
    Small(VecDeque<(Address, T)>),
    Large(BTreeMap<Address, T>),
}
pub struct Prefix(
    Option<(Map<u64>, BTreeSet<Address>)>,
    Option<BTreeSet<Address>>,
);
mod consensus {
    pub mod heartbeat {
        use super::super::*;
        pub struct HeartbeatSnapshot(Prefix, Map<u64>);
    }
}
use consensus::heartbeat::HeartbeatSnapshot as Snapshot;
pub struct Heart(AddressKey, u64, u32, HorizonStatus, Option<Snapshot>);

macro_rules! edge {
    ($ty:ty,$name:ident) => {
        extern "Rust" {
            fn $name(d: *mut ()) -> Result<$ty, DecodeError>;
        }
        impl Decode for $ty {
            #[inline(never)]
            fn decode<D: Decoder>(d: &mut D) -> Result<Self, DecodeError> {
                unsafe { $name(std::ptr::from_mut(d).cast()) }
            }
        }
    };
}
edge!(Snapshot, snapshot);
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
pub struct Timestamp(i64);
impl Decode for Timestamp {
    #[inline]
    fn decode<D: Decoder>(d: &mut D) -> Result<Self, DecodeError> {
        Ok(Self(i64::decode(d)?))
    }
}

impl Decode for Heart {
    fn decode<D: Decoder>(d: &mut D) -> Result<Self, DecodeError> {
        Ok(Self(
            Decode::decode(d)?,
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
type Pulse = Envelope<BlockSignature, Heart>;
#[inline(never)]
pub fn message<D: Decoder>(d: &mut D) -> Result<Pulse, DecodeError> {
    Ok(Pulse::decode(d)?)
}
fn main() {
    std::hint::black_box(varint_decode_i64::<SliceReader> as *const ());

    std::hint::black_box(message::<DecoderImpl<SliceReader, Configuration>> as *const ());
}
pub struct HorizonStatus(Timestamp, u64);
impl Decode for HorizonStatus {
    fn decode<D: Decoder>(d: &mut D) -> Result<Self, DecodeError> {
        Ok(Self(Decode::decode(d)?, Decode::decode(d)?))
    }
}
