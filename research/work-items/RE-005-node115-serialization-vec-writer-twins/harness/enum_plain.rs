//! Six-variant outer / three-variant inner enum into a Vec<u8>: node 115 0x5820410.
//! m_tag::put is a build device for the out-of-line one-byte append 0x5b2c010 that the inner tags go through.
use size_model::*;
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;

pub mod m_callees {
    use super::*;
    #[repr(C)]
    pub struct VecSig(pub [u64; 3]);
    impl Encode for VecSig {
        #[inline(never)]
        fn encode<E: Encoder>(&self, e: &mut E) -> Res {
            black_box(&self.0);
            varint_u64(e.writer(), black_box(1))
        }
    }
    #[repr(C)]
    pub struct ThreeChunks(pub [u64; 10]);
    impl Encode for ThreeChunks {
        #[inline(never)]
        fn encode<E: Encoder>(&self, e: &mut E) -> Res {
            black_box(&self.0);
            varint_u64(e.writer(), black_box(2))
        }
    }
    pub enum L1Map {
        Small(VecDeque<u8>),
        Large(BTreeMap<u64, u8>),
    }
    #[repr(C)]
    pub struct TwoNiches32 {
        pub a: L1Map,
        pub b: L1Map,
        pub h: [u8; 32],
    }
    impl Encode for TwoNiches32 {
        #[inline(never)]
        fn encode<E: Encoder>(&self, e: &mut E) -> Res {
            black_box(self as *const _);
            varint_u64(e.writer(), black_box(3))
        }
    }
    #[repr(C)]
    pub struct V0Data {
        pub a: VecSig,
        pub b: VecSig,
        pub h1: [u8; 32],
        pub h2: [u8; 32],
    }
    impl Encode for V0Data {
        #[inline]
        fn encode<E: Encoder>(&self, e: &mut E) -> Res {
            self.h1.encode(e)?;
            self.a.encode(e)?;
            self.b.encode(e)?;
            self.h2.encode(e)?;
            Ok(())
        }
    }
    #[repr(C)]
    pub struct V1Data {
        pub m: TwoNiches32,
        pub h2: [u8; 32],
    }
    impl Encode for V1Data {
        #[inline]
        fn encode<E: Encoder>(&self, e: &mut E) -> Res {
            self.m.encode(e)?;
            self.h2.encode(e)?;
            Ok(())
        }
    }
}

pub mod m_tag {
    use super::*;
    #[inline(never)]
    pub fn put(v: &mut Vec<u8>, b: &[u8]) { v.extend_from_slice(b) }
    pub fn inner_tag(v: u32, e: &mut Vecer) -> Res { put(&mut e.writer.inner, &[v as u8]); Ok(()) }
}
pub mod m_inner {
    use super::m_tag::*;
    use super::{m_callees::*, *};
    pub enum InnerEnum3 {
        V0(V0Data),
        V1(V1Data),
        V2(Box<ThreeChunks>),
    }
    impl InnerEnum3 {
        #[inline]
        pub fn encode(&self, e: &mut Vecer) -> Res {
            match self {
                InnerEnum3::V0(d) => { inner_tag(0, e)?; d.encode(e)?; Ok(()) }
                InnerEnum3::V1(d) => { inner_tag(1, e)?; d.encode(e)?; Ok(()) }
                InnerEnum3::V2(bx) => { inner_tag(2, e)?; (**bx).encode(e)?; Ok(()) }
            }
        }
    }
}

pub mod m_outer {
    use super::{m_inner::*, *};
    pub enum Enum6 {
        V0 { bytes: Vec<u8>, inner: InnerEnum3, round: usize },
        V1 { b: PairUsize, a: usize },
        V2,
        V3,
        V4,
        V5,
    }
    impl Enum6 {
        pub fn encode(&self, e: &mut Vecer) -> Res {
            match self {
                Enum6::V0 { bytes, inner, round } => {
                    0u32.encode(e)?;
                    bytes.encode(e)?;
                    round.encode(e)?;
                    inner.encode(e)?;
                    Ok(())
                }
                Enum6::V1 { b, a } => {
                    1u32.encode(e)?;
                    a.encode(e)?;
                    b.encode(e)?;
                    Ok(())
                }
                Enum6::V2 => { 2u32.encode(e)?; Ok(()) }
                Enum6::V3 => { 3u32.encode(e)?; Ok(()) }
                Enum6::V4 => { 4u32.encode(e)?; Ok(()) }
                Enum6::V5 => { 5u32.encode(e)?; Ok(()) }
            }
        }
    }
}

#[inline(never)] pub fn go(x: &m_outer::Enum6, e: &mut Vecer) -> Res { x.encode(e) }
#[inline(never)] pub fn all(v: &mut Vec<u64>, n: usize) { reserve_users(v, &mut vec![], n);
 black_box(<PairUsize as Encode>::encode::<Vecer> as fn(&PairUsize, &mut Vecer) -> Res);
 black_box(<Vec<u8> as Encode>::encode::<Vecer> as fn(&Vec<u8>, &mut Vecer) -> Res);
 let mut s = Vecer { config: [0; 2], writer: VecWriter { inner: vec![] } };
 m_tag::put(&mut s.writer.inner, black_box(&[7,8])); }
fn main() { black_box(go as *const ()); all(&mut vec![], std::env::args().count()); }
