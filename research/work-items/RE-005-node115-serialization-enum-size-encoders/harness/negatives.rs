//! Structural negative-control harnesses for RE-005 enum size encoders (must NOT match target FDEs).
use size_model::*;
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;
use std::sync::Arc;

#[repr(C)]
pub struct VecSig(pub [u64; 3]);
impl Encode for VecSig {
    #[inline(never)]
    fn encode<E: Encoder>(&self, e: &mut E) -> Res { black_box(&self.0); varint_u64(e.writer(), black_box(1)) }
}
#[repr(C)]
pub struct ThreeChunks(pub [u64; 10]);
impl Encode for ThreeChunks {
    #[inline(never)]
    fn encode<E: Encoder>(&self, e: &mut E) -> Res { black_box(&self.0); varint_u64(e.writer(), black_box(2)) }
}
pub enum L1Map { Small(VecDeque<u8>), Large(BTreeMap<u64, u8>) }
#[repr(C)]
pub struct TwoNiches32 { pub a: L1Map, pub b: L1Map, pub h: [u8; 32] }
impl Encode for TwoNiches32 {
    #[inline(never)]
    fn encode<E: Encoder>(&self, e: &mut E) -> Res { black_box(self as *const _); varint_u64(e.writer(), black_box(3)) }
}
#[repr(C)]
pub struct V0Data { pub a: VecSig, pub b: VecSig, pub h1: [u8; 32], pub h2: [u8; 32] }
impl Encode for V0Data {
    #[inline]
    fn encode<E: Encoder>(&self, e: &mut E) -> Res { self.h1.encode(e)?; self.a.encode(e)?; self.b.encode(e)?; self.h2.encode(e)?; Ok(()) }
}
#[repr(C)]
pub struct V1Data { pub m: TwoNiches32, pub h2: [u8; 32] }
impl Encode for V1Data {
    #[inline]
    fn encode<E: Encoder>(&self, e: &mut E) -> Res { self.m.encode(e)?; self.h2.encode(e)?; Ok(()) }
}
pub enum InnerEnum3 { V0(V0Data), V1(V1Data), V2(Box<ThreeChunks>) }
impl Encode for InnerEnum3 {
    #[inline]
    fn encode<E: Encoder>(&self, e: &mut E) -> Res {
        match self {
            InnerEnum3::V0(d) => { 0u32.encode(e)?; d.encode(e)?; Ok(()) }
            InnerEnum3::V1(d) => { 1u32.encode(e)?; d.encode(e)?; Ok(()) }
            InnerEnum3::V2(bx) => { 2u32.encode(e)?; (**bx).encode(e)?; Ok(()) }
        }
    }
}
/// Negative control 1: swaps `round` and `bytes` encoding order in `V0`.
pub enum NegEnum6Swapped {
    V0 { bytes: Vec<u8>, inner: InnerEnum3, round: usize },
    V1 { b: PairUsize, a: usize },
    V2, V3, V4, V5,
}
impl Encode for NegEnum6Swapped {
    fn encode<E: Encoder>(&self, e: &mut E) -> Res {
        match self {
            NegEnum6Swapped::V0 { bytes, inner, round } => {
                0u32.encode(e)?; round.encode(e)?; bytes.encode(e)?; inner.encode(e)?; Ok(())
            }
            NegEnum6Swapped::V1 { b, a } => { 1u32.encode(e)?; a.encode(e)?; b.encode(e)?; Ok(()) }
            NegEnum6Swapped::V2 => { 2u32.encode(e)?; Ok(()) }
            NegEnum6Swapped::V3 => { 3u32.encode(e)?; Ok(()) }
            NegEnum6Swapped::V4 => { 4u32.encode(e)?; Ok(()) }
            NegEnum6Swapped::V5 => { 5u32.encode(e)?; Ok(()) }
        }
    }
}

#[repr(C)]
pub struct Big0(pub [u64; 10]);
impl Encode for Big0 {
    #[inline(never)]
    fn encode<E: Encoder>(&self, e: &mut E) -> Res { black_box(&self.0); varint_u64(e.writer(), black_box(1)) }
}
#[repr(C)]
pub struct State4e09(pub [u64; 10]);
impl Encode for State4e09 {
    #[inline(never)]
    fn encode<E: Encoder>(&self, e: &mut E) -> Res { black_box(&self.0); varint_u64(e.writer(), black_box(2)) }
}
#[repr(C)]
pub struct Elem432(pub [u64; 54]);
#[inline(never)]
pub fn encode_slice432<E: Encoder>(s: &[Elem432], e: &mut E) -> Res { black_box((s.as_ptr(), s.len())); varint_u64(e.writer(), black_box(3)) }

#[repr(usize)]
pub enum Enum12 {
    V0(Box<Big0>), V1(Box<Arc<Vec<u8>>>), V2 { head: Head, items: Box<[Elem432]> }, V3(Head), V4(Box<State4e09>),
    V5, V6, V7, V8, V9 { n: usize, h: Box<OutHash32> }, V10 { n: usize, h: Box<OutHash32> }, V11([u8; 8]),
}
impl Encode for Enum12 {
    #[inline]
    fn encode<E: Encoder>(&self, e: &mut E) -> Res {
        match self {
            Enum12::V0(x) => { 0u32.encode(e)?; x.encode(e)?; Ok(()) }
            Enum12::V1(x) => { 1u32.encode(e)?; x.encode(e)?; Ok(()) }
            Enum12::V2 { head, items } => { 2u32.encode(e)?; head.encode(e)?; encode_slice432(items, e)?; Ok(()) }
            Enum12::V3(head) => { 3u32.encode(e)?; head.encode(e)?; Ok(()) }
            Enum12::V4(x) => { 4u32.encode(e)?; x.encode(e)?; Ok(()) }
            Enum12::V5 => { 5u32.encode(e)?; Ok(()) }
            Enum12::V6 => { 6u32.encode(e)?; Ok(()) }
            Enum12::V7 => { 7u32.encode(e)?; Ok(()) }
            Enum12::V8 => { 8u32.encode(e)?; Ok(()) }
            Enum12::V9 { n, h } => { 9u32.encode(e)?; n.encode(e)?; h.encode(e)?; Ok(()) }
            Enum12::V10 { n, h } => { 10u32.encode(e)?; n.encode(e)?; h.encode(e)?; Ok(()) }
            Enum12::V11(b) => { 11u32.encode(e)?; b.encode(e)?; Ok(()) }
        }
    }
}

/// Negative control 2: unboxed `&Enum12` without outer `Box` dereference.
#[inline(never)]
pub fn neg_enum12_unboxed(x: &Enum12, e: &mut Sizer) -> Res {
    x.encode(e)
}
#[inline(never)]
pub fn call_neg_enum6(x: &NegEnum6Swapped, e: &mut Sizer) -> Res {
    x.encode(e)
}
fn main() {
    black_box(call_neg_enum6 as *const ());
    black_box(neg_enum12_unboxed as *const ());
}
