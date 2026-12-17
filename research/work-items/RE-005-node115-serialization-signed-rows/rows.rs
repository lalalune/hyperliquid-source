use bincode_fork::*;
use signed_wrap::Signed;
pub struct BlockSignature {
    pub r: [u64; 4],
    pub s: [u64; 4],
    pub v: u8,
}
impl Decode for BlockSignature {
    #[inline]
    fn decode<D: Decoder>(d: &mut D) -> Result<Self, DecodeError> {
        let x = RawSignature::decode(d)?;
        Ok(Self {
            r: x.r,
            s: x.s,
            v: x.v,
        })
    }
}

pub mod consensus {
    pub mod heartbeat {
        use super::super::*;
        use std::collections::{BTreeMap, BTreeSet, VecDeque};
        type K = [u8; 20];
        pub enum Weights {
            Small(VecDeque<(K, u64)>),
            Large(BTreeMap<K, u64>),
        }
        pub struct Group(Weights, BTreeSet<K>);
        pub struct Prefix(Option<Group>, Option<BTreeSet<K>>);
        pub struct HeartbeatSnapshot(Prefix, Weights);
        extern "Rust" {
            fn snapshot(d: *mut ()) -> Result<HeartbeatSnapshot, DecodeError>;
        }
        impl Decode for HeartbeatSnapshot {
            #[inline(never)]
            fn decode<D: Decoder>(d: &mut D) -> Result<Self, DecodeError> {
                unsafe { snapshot(std::ptr::from_mut(d).cast()) }
            }
        }
    }
}
use consensus::heartbeat::*;
pub struct SignedPair {
    pub sig: BlockSignature,
    pub payload: Pair,
}
impl Decode for SignedPair {
    #[inline(always)]
    fn decode<D: Decoder>(d: &mut D) -> Result<Self, DecodeError> {
        Ok(Self {
            sig: Decode::decode(d)?,
            payload: Decode::decode(d)?,
        })
    }
}
pub struct Timestamp(i64);
impl Decode for Timestamp {
    #[inline]
    fn decode<D: Decoder>(d: &mut D) -> Result<Self, DecodeError> {
        d.claim_bytes_read(8)?;
        Ok(Self(varint_decode_i64(d.reader(), Endian::Little)?))
    }
}
pub struct Heartbeat(
    pub [u8; 20],
    pub u64,
    pub u32,
    pub Timestamp,
    pub u64,
    pub Option<HeartbeatSnapshot>,
);
impl Decode for Heartbeat {
    #[inline]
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
type Row = Signed<Heartbeat, BlockSignature>;
#[inline(never)]
pub fn message<D: Decoder>(d: &mut D) -> Result<Row, DecodeError> {
    Ok(Decode::decode(d)?)
}
pub struct Pair([u8; 20], [u8; 20], u32, u64);
impl Decode for Pair {
    #[inline]
    fn decode<D: Decoder>(d: &mut D) -> Result<Self, DecodeError> {
        Ok(Self(
            Decode::decode(d)?,
            Decode::decode(d)?,
            Decode::decode(d)?,
            Decode::decode(d)?,
        ))
    }
}
#[inline(never)]
pub fn pair<D: Decoder>(d: &mut D) -> Result<SignedPair, DecodeError> {
    Ok(Decode::decode(d)?)
}
fn main() {
    std::hint::black_box(pair::<DecoderImpl<SliceReader, Configuration>> as *const ());
    std::hint::black_box(
        RawSignature::decode::<DecoderImpl<SliceReader, Configuration>> as *const (),
    );
    std::hint::black_box(message::<DecoderImpl<SliceReader, Configuration>> as *const ());
    std::hint::black_box(varint_decode_i64::<SliceReader> as *const ());
}
