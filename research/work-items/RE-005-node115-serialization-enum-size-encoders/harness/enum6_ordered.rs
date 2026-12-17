//! Clean-room six-variant outer / three-variant inner enum size encoder (byte-ordered varint)
//! targeting node #115 0x2cd6aa0 (817 B).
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
            varint_u64_ordered(e.writer(), Endian::Little, black_box(1))
        }
    }
    #[repr(C)]
    pub struct ThreeChunks(pub [u64; 10]);
    impl Encode for ThreeChunks {
        #[inline(never)]
        fn encode<E: Encoder>(&self, e: &mut E) -> Res {
            black_box(&self.0);
            varint_u64_ordered(e.writer(), Endian::Little, black_box(2))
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
            varint_u64_ordered(e.writer(), Endian::Little, black_box(3))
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

pub mod m_inner {
    use super::{m_callees::*, *};
    pub enum InnerEnum3 {
        V0(V0Data),
        V1(V1Data),
        V2(Box<ThreeChunks>),
    }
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
    impl Encode for Enum6 {
        fn encode<E: Encoder>(&self, e: &mut E) -> Res {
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

#[inline(never)]
pub fn go(x: &m_outer::Enum6, e: &mut Sizer) -> Res {
    x.encode(e)
}
pub mod u2 {
    use super::*;
    #[inline(never)]
    pub fn f() {
        black_box(<PairUsize as Encode>::encode::<Sizer> as fn(&PairUsize, &mut Sizer) -> Res);
    }
}
pub mod u3 {
    use super::*;
    #[inline(never)]
    pub fn f() {
        black_box(<Vec<u8> as Encode>::encode::<Sizer> as fn(&Vec<u8>, &mut Sizer) -> Res);
    }
}
fn main() {
    black_box(go as *const ());
    u2::f();
    u3::f();
    let mut s = Sizer {
        config: [0; 2],
        writer: SizeWriter { bytes_written: 0 },
    };
    let _ = black_box(varint_u64_ordered(&mut s.writer, black_box(Endian::Big), 7));
}
