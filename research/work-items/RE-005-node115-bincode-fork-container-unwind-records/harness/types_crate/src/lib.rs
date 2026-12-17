#![forbid(unsafe_code)]
//! Element layouts with destructors. Sizes, alignment and drop behaviour follow the target; names do not.
use bincode_fork::{Decode, DecodeError, Decoder};
use std::sync::Arc;

/// Arc payloads whose destructor can unwind.
pub struct P1(pub Vec<u8>, pub Box<dyn Fn() + Send + Sync>);
pub struct P2(pub Vec<u64>, pub Box<dyn Fn() + Send + Sync>);
/// 32 bytes.
pub type Pair32 = (Box<[u8]>, Box<[u8]>);
/// 16 bytes, decoded through a function pointer.
pub struct Arcs16(pub Arc<P1>, pub Arc<P2>);
/// 16 bytes, decoded through its own impl.
pub struct Arcs16Dir(pub Arc<P1>, pub Arc<P2>);
pub struct Mid(pub Vec<u64>, pub [u64; 41]);
/// 400 bytes.
pub struct Row400(pub Vec<[u8; 32]>, pub Mid, pub Vec<Arc<P1>>);
/// 20-byte key behind two newtypes.
#[derive(PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct Fixed20(pub [u8; 20]);
#[derive(PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct Addr(pub Fixed20);

const _: () = assert!(core::mem::size_of::<Pair32>() == 32);
const _: () = assert!(core::mem::size_of::<Arcs16>() == 16);
const _: () = assert!(core::mem::size_of::<Row400>() == 400);

impl Decode for Arcs16Dir {
    #[inline(never)]
    fn decode<D: Decoder>(d: &mut D) -> Result<Self, DecodeError> {
        let a = u64::decode(d)?;
        let (p1, p2) = (P1(vec![a as u8], Box::new(|| ())), P2(vec![a], Box::new(|| ())));
        Ok(Arcs16Dir(Arc::new(p1), Arc::new(p2)))
    }
}

impl Decode for Fixed20 {
    #[inline]
    fn decode<D: Decoder>(d: &mut D) -> Result<Self, DecodeError> {
        Ok(Fixed20(Decode::decode(d)?))
    }
}

impl Decode for Addr {
    #[inline]
    fn decode<D: Decoder>(d: &mut D) -> Result<Self, DecodeError> {
        Ok(Addr(Decode::decode(d)?))
    }
}

/// Instantiates grow_one and Arc::drop_slow in this crate, so the decoders reach them through GOT slots.
#[inline(never)]
pub fn grow_host(
    v1: &mut Vec<Pair32>, a1: Pair32,
    v2: &mut Vec<Arcs16>, a2: Arcs16,
    v3: &mut Vec<Arcs16Dir>, a3: Arcs16Dir,
    v4: &mut Vec<Row400>, a4: Row400,
) {
    v1.push(a1);
    v2.push(a2);
    v3.push(a3);
    v4.push(a4);
}

#[inline(never)]
pub fn drop_host(a: Arc<P1>, b: Arc<P2>) {
    drop(a);
    drop(b);
}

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
        Ok(T72A8Dir(out))
    }
}

/// Hosts `RawVec::grow_one` monomorphizations in a sibling CGU so ThinLTO emits
/// cross-CGU `GOTPCREL` indirect calls matching node #115.
#[inline(never)]
pub fn grow_plain(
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

/// Only makes this unit large enough that rustc does not merge it into another one.
pub struct Fill<const N: usize>(pub [u64; N]);
impl<const N: usize> Decode for Fill<N> {
    #[inline(never)]
    fn decode<D: Decoder>(d: &mut D) -> Result<Self, DecodeError> {
        let mut out = [0u64; N];
        for x in &mut out {
            *x = u64::decode(d)?;
        }
        Ok(Fill(out))
    }
}
