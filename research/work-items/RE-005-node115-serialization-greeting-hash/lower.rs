//! Object-only lower decoder. The record, map pair and signature are external ABI boundaries.
#![allow(dead_code)]
#[global_allocator]
static ALLOC: jem_shim::JemShim = jem_shim::JemShim;
use bincode_fork::*;
use std::collections::{BTreeMap, VecDeque};
pub struct Signature([u64; 4], [u64; 4], u8);
pub enum Map {
    Small(VecDeque<([u8; 20], Signature)>),
    Large(BTreeMap<[u8; 20], Signature>),
}
pub struct Hash([u8; 32]);
impl Decode for Hash {
    fn decode<D: Decoder>(d: &mut D) -> Result<Self, DecodeError> {
        Ok(Self(Decode::decode(d)?))
    }
}
mod last {
    use super::*;
    pub struct Last([u8; 32]);
    impl Decode for Last {
        #[inline(never)]
        fn decode<D: Decoder>(d: &mut D) -> Result<Self, DecodeError> {
            Ok(Self(read_last(d)?))
        }
    }
}
use last::*;
mod record {
    use super::*;
    pub struct Record {
        pub bytes: [u8; 2048],
        pub first: usize,
        pub second: usize,
    }
    pub struct Fixed(Box<(Record, Record, Record)>);
    pub struct Maps(Hash, Map, Map);
    extern "Rust" {
        fn read_maps(d: *mut ()) -> Result<Maps, DecodeError>;
        fn read_sig(d: *mut ()) -> Result<Signature, DecodeError>;
        fn record(d: *mut ()) -> Result<Record, DecodeError>;
    }
    macro_rules! opaque {
        ($name:ty,$f:ident) => {
            impl Decode for $name {
                #[inline(never)]
                fn decode<D: Decoder>(d: &mut D) -> Result<Self, DecodeError> {
                    unsafe { $f(std::ptr::from_mut(d).cast()) }
                }
            }
        };
    }
    opaque!(Signature, read_sig);
    opaque!(Maps, read_maps);
    opaque!(Record, record);
    fn triple<D: Decoder>(d: &mut D) -> Result<(Record, Record, Record), DecodeError> {
        Ok((Record::decode(d)?, Record::decode(d)?, Record::decode(d)?))
    }
    fn inner<D: Decoder>(d: &mut D) -> Result<(Record, Record, Record), DecodeError> {
        triple(d)
    }
    #[inline(always)]
    pub fn fixed<D: Decoder>(d: &mut D) -> Result<Fixed, DecodeError> {
        let records = inner(d)?;
        Ok(Fixed(Box::new(records)))
    }
}
use record::*;
pub struct Vectors(Hash, Vec<Signature>, Vec<Signature>);
impl Decode for Vectors {
    #[inline]
    fn decode<D: Decoder>(d: &mut D) -> Result<Self, DecodeError> {
        Ok(Self(
            Decode::decode(d)?,
            decode_vec_fn(d, Signature::decode)?,
            decode_vec_fn(d, Signature::decode)?,
        ))
    }
}
pub enum GreetingHash {
    S(Vectors, Last),
    M(Maps, Hash),
    F(Fixed),
}
impl Decode for GreetingHash {
    #[inline(never)]
    fn decode<D: Decoder>(d: &mut D) -> Result<Self, DecodeError> {
        match u32::decode(d)? {
            0 => Ok(Self::S(Decode::decode(d)?, Decode::decode(d)?)),
            1 => Ok(Self::M(Decode::decode(d)?, Decode::decode(d)?)),
            2 => Ok(Self::F(fixed(d)?)),
            found => Err(DecodeError::UnexpectedVariant {
                type_name: "GreetingHash",
                allowed: &AllowedEnumVariants::Range { min: 0, max: 2 },
                found,
            }),
        }
    }
}
#[inline(never)]
fn entry(d: &mut DecoderImpl<SliceReader, Configuration>) -> Result<GreetingHash, DecodeError> {
    Ok(GreetingHash::decode(d)?)
}
fn main() {
    std::hint::black_box(
        decode_vec_fn::<Signature, DecoderImpl<SliceReader, Configuration>> as *const (),
    );
    std::hint::black_box(entry as *const ());
}
