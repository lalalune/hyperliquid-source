#![forbid(unsafe_code)]

use bincode_fork::{Decode, DecodeError, Decoder};
use std::hint::black_box;

pub struct T32BoxPair(pub Box<[u8]>, pub Box<[u8]>);

pub struct Inner32(pub [u8; 32]);

impl Decode for Inner32 {
    #[inline(never)]
    fn decode<D: Decoder>(d: &mut D) -> Result<Self, DecodeError> {
        let mut out = [0u8; 32];
        let x = u64::decode(d)?;
        out[0] = x as u8;
        Ok(Inner32(out))
    }
}

#[inline(never)]
pub fn grow_host_pair(v: &mut Vec<(Box<[u8]>, Box<[u8]>)>, a: (Box<[u8]>, Box<[u8]>)) {
    v.push(a);
}

#[inline(never)]
pub fn grow_host_struct(v: &mut Vec<T32BoxPair>, a: T32BoxPair) {
    v.push(a);
}

#[inline(never)]
pub fn target_ref_fn(x: &u64) -> u64 {
    black_box(*x).wrapping_add(1)
}
