#![forbid(unsafe_code)]
extern crate bincode_fork;

use bincode_fork::{Decode, DecodeError, Decoder};

pub struct T24A8(pub [u64; 3]);
pub struct T32A1(pub [u8; 32]);
pub struct T32A8(pub [u64; 4]);
pub struct T72A8(pub [u64; 9]);
pub struct T72A8Dir(pub [u64; 9]);
pub struct T96A8(pub [u64; 12]);
pub struct T104A8(pub [u64; 13]);

impl Decode for T72A8Dir {
    #[inline(never)]
    fn decode<D: Decoder>(d: &mut D) -> Result<Self, DecodeError> {
        let d = std::hint::black_box(d);
        let mut out = [0u64; 9];
        for x in &mut out {
            *x = u64::decode(d)?;
        }
        check_triple(&out);
        Ok(T72A8Dir(out))
    }
}

/// Unwind variant (RE-005-node115-serialization-unwind-records): the element decoder of #115
/// (0x542efe0, a signature triple) may unwind; a check that can panic gives the stand-in the same property.
#[inline(never)]
pub fn check_triple(words: &[u64; 9]) {
    if words[8] > u8::MAX as u64 {
        panic!("recovery id out of range");
    }
}

/// Hosts `RawVec::grow_one` monomorphizations in a sibling CGU so ThinLTO emits
/// cross-CGU `GOTPCREL` indirect calls matching node #115.
#[inline(never)]
pub fn grow_host(
    v1: &mut Vec<T24A8>,
    a1: T24A8,
    v2: &mut Vec<T32A1>,
    a2: T32A1,
    v3: &mut Vec<T32A8>,
    a3: T32A8,
    v4: &mut Vec<T72A8>,
    a4: T72A8,
    v5: &mut Vec<T96A8>,
    a5: T96A8,
    v6: &mut Vec<T104A8>,
    a6: T104A8,
    v7: &mut Vec<T72A8Dir>,
    a7: T72A8Dir,
) {
    v1.push(a1);
    v2.push(a2);
    v3.push(a3);
    v4.push(a4);
    v5.push(a5);
    v6.push(a6);
    v7.push(a7);
}
