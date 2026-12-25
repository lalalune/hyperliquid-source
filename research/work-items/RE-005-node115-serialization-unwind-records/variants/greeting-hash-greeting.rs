//! Object-only probe. Three external functions stand in for separately decoded fields.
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
pub struct Record([u64; 2], [u8; 2048]);
pub type Fixed = Box<[Record; 3]>;
pub struct Proof(Signature);
pub enum Second {
    Small(VecDeque<([u8; 20], Proof)>),
    Large(BTreeMap<[u8; 20], Proof>),
}
pub struct Maps(Hash, Map, Second);
extern "Rust" {
    fn read_maps(d: *mut ()) -> Result<Maps, DecodeError>;
    fn read_sig(d: *mut ()) -> Result<Signature, DecodeError>;
    fn read_records(d: *mut ()) -> Result<Fixed, DecodeError>;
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
#[inline(never)]
fn fixed<D: Decoder>(d: &mut D) -> Result<Fixed, DecodeError> {
    unsafe { read_records(std::ptr::from_mut(d).cast()) }
}
pub struct Vectors(Hash, Vec<Signature>, Vec<Signature>);
impl Decode for Vectors {
    #[inline]
    fn decode<D: Decoder>(d: &mut D) -> Result<Self, DecodeError> {
        Ok(Self(
            Decode::decode(d)?,
            Decode::decode(d)?,
            Decode::decode(d)?,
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
#[inline(never)]
fn tail_probe(a: Box<u64>) -> u64 {
    *std::hint::black_box(a) + 1
}
fn main() {
    std::hint::black_box(tail_probe as fn(Box<u64>) -> u64);
    std::hint::black_box(entry as *const ());
}
