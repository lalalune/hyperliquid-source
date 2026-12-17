use std::mem::size_of;
#[global_allocator]
static ALLOC: jem_shim::JemShim = jem_shim::JemShim;
use bincode_fork::*;
use signed_wrap::Signed;
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    sync::Arc,
};
type Address = [u8; 20];
type Hash = [u8; 32];
pub enum Map<T> {
    Small(VecDeque<(Address, T)>),
    Large(BTreeMap<Address, T>),
}
pub struct Qc([u64; 5], Hash, Map<RawSignature>);
pub struct Timeout(u64, Qc, Map<(u64, RawSignature)>);
pub enum Parent {
    Qc(Qc),
    Timeout(Timeout, Option<Qc>),
}
pub struct Header(Address, Vec<Hash>, [u32; 3], Parent);
pub struct Group(u64, u64);
pub struct RecordHash(Address, Group, u64, u64, u64, Hash);
pub struct Outer(Address, Group, u64, Qc);
pub struct Prefix(
    Option<(Map<u64>, BTreeSet<Address>)>,
    Option<BTreeSet<Address>>,
);
pub struct Snapshot(Prefix, Map<u64>);
pub struct Heart(Address, u64, u32, Timestamp, u64, Option<Snapshot>);
pub struct Pair(Address, Address, u32, u64);

pub struct Two(BlockSignature, Pair);
// Outlined payload readers are unresolved ABI boundaries in this object-only probe.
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
edge!(Timeout, timeout);
edge!(Header, header);
edge!(RecordHash, record_hash);
edge!(Outer, outer);

pub struct Pulse(Heart, BlockSignature);
edge!(Snapshot, snapshot);

pub enum Msg {
    Bytes(Arc<Vec<u8>>),
    Timeout(Timeout),
    Block(Signed<Header, BlockSignature>),
    Vote(Signed<RecordHash, BlockSignature>),
    Other(Signed<Outer, BlockSignature>),
    Beat(Pulse),
    Two(Two),
}
impl Decode for Msg {
    #[inline]
    fn decode<D: Decoder>(d: &mut D) -> Result<Self, DecodeError> {
        match u32::decode(d)? {
            0 => Ok(Self::Bytes(Arc::new(decode_bytes(d, u8::decode)?))),
            1 => Ok(Self::Timeout(Decode::decode(d)?)),
            2 => Ok(Self::Block(Decode::decode(d)?)),
            3 => Ok(Self::Vote(Decode::decode(d)?)),
            4 => Ok(Self::Other(Decode::decode(d)?)),
            5 => Ok(Self::Beat(Decode::decode(d)?)),
            6 => Ok(Self::Two(Decode::decode(d)?)),
            found => Err(DecodeError::UnexpectedVariant {
                type_name: "Msg",
                allowed: &AllowedEnumVariants::Range { min: 0, max: 6 },
                found,
            }),
        }
    }
}
pub struct Packet(AddressKey, Msg);
impl Decode for Packet {
    #[inline(never)]
    fn decode<D: Decoder>(d: &mut D) -> Result<Self, DecodeError> {
        Ok(Self(Decode::decode(d)?, Decode::decode(d)?))
    }
}
fn main() {
    std::hint::black_box(Packet::decode::<DecoderImpl<SliceReader, Configuration>> as *const ());
}

pub struct BlockSignature {
    pub r: [u64; 4],
    pub s: [u64; 4],
    pub v: u8,
}
impl Decode for BlockSignature {
    #[inline]
    fn decode<D: Decoder>(d: &mut D) -> Result<Self, DecodeError> {
        let x = match RawSignature::decode(d) {
            Ok(x) => x,
            Err(e) => return Err(e),
        };
        Ok(Self {
            r: x.r,
            s: x.s,
            v: x.v,
        })
    }
}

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
        d.claim_bytes_read(8)?;
        Ok(Self(varint_decode_i64(d.reader(), Endian::Little)?))
    }
}

impl Decode for Two {
    #[inline(never)]
    fn decode<D: Decoder>(d: &mut D) -> Result<Self, DecodeError> {
        Ok(Self(Decode::decode(d)?, Decode::decode(d)?))
    }
}
impl Decode for Pulse {
    #[inline(never)]
    fn decode<D: Decoder>(d: &mut D) -> Result<Self, DecodeError> {
        let sig = BlockSignature::decode(d)?;
        Ok(Self(Heart::decode(d)?, sig))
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
            Decode::decode(d)?,
        ))
    }
}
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
const _: () = {
    assert!(size_of::<Msg>() == 376);
    assert!(size_of::<Packet>() == 400);
    assert!(std::mem::offset_of!(Packet, 0) == 376);
    assert!(size_of::<Header>() == 304);
    assert!(size_of::<Timeout>() == 144);
    assert!(size_of::<RecordHash>() == 96);
    assert!(size_of::<Outer>() == 152);
    assert!(size_of::<Pulse>() == 240);
    assert!(size_of::<Two>() == 128);
    assert!(size_of::<Result<Two, DecodeError>>() == 136);
};
