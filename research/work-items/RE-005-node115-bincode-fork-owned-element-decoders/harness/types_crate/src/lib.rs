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
