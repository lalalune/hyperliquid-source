//! MIT enum-size-encoders layout reused for vector-writer comparison at 0x542cc40.
//! Nested bodies are interface stand-ins, never claimed as recovered helpers.
use writer_model::*;
use std::hint::black_box;
use std::sync::Arc;

pub mod m_callees {
    use super::*;
    #[repr(C)]
    pub struct Big0(pub [u64; 10]);
    impl Encode for Big0 {
        #[inline(never)]
        fn encode<E: Encoder>(&self, e: &mut E) -> Res {
            black_box(&self.0);
            varint_u64(e.writer(), black_box(1))
        }
    }
    #[repr(C)]
    pub struct State4e09(pub [u64; 10]);
    impl Encode for State4e09 {
        #[inline(never)]
        fn encode<E: Encoder>(&self, e: &mut E) -> Res {
            black_box(&self.0);
            varint_u64(e.writer(), black_box(2))
        }
    }
    #[repr(C)]
    pub struct Elem432(pub [u64; 54]);
    #[inline(never)]
    pub fn encode_slice432<E: Encoder>(s: &[Elem432], e: &mut E) -> Res {
        black_box((s.as_ptr(), s.len()));
        varint_u64(e.writer(), black_box(3))
    }
}

pub mod m_enum {
    use super::{m_callees::*, *};
    #[repr(usize)]
    pub enum Enum12 {
        V0(Box<Big0>),
        V1(Box<Arc<Vec<u8>>>),
        V2 { head: Head, items: Box<[Elem432]> },
        V3(Head),
        V4(Box<State4e09>),
        V5,
        V6,
        V7,
        V8,
        V9 { n: usize, h: Box<OutHash32> },
        V10 { n: usize, h: Box<OutHash32> },
        V11([u8; 8]),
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
}

#[inline(never)]
pub fn go(x: &Box<m_enum::Enum12>, e: &mut Buffer) -> Res {
    x.encode(e)
}
pub mod u1 {
    use super::*;
    #[inline(never)]
    pub fn f() {
        black_box(<Head as Encode>::encode::<Buffer> as fn(&Head, &mut Buffer) -> Res);
    }
}
pub mod u2 {
    use super::*;
    #[inline(never)]
    pub fn f() {
        black_box(<Vec<u8> as Encode>::encode::<Buffer> as fn(&Vec<u8>, &mut Buffer) -> Res);
    }
}
fn main() {
    black_box(go as *const ());
    u1::f();
    u2::f();
}
