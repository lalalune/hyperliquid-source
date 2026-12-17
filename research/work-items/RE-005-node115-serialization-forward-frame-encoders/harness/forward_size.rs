//! Clean-room ForwardFrame SizeWriter encoder targeting node #115 0x581ec90 (1,217 B).
use bincode_model::*;
use std::hint::black_box;
use std::sync::Arc;

pub mod m_types {
    use super::*;
    #[repr(C)]
    pub struct SigRef<'a> { pub r: [u64; 4], pub s: [u64; 4], pub v: &'a u8 }
    impl Encode for SigRef<'_> {
        #[inline(never)]
        fn encode<E: Encoder>(&self, e: &mut E) -> Res {
            black_box(self as *const _);
            varint_u64(e.writer(), black_box(1))
        }
    }
    #[repr(C)]
    pub struct Sig { pub r: [u64; 4], pub s: [u64; 4], pub v: u8 }
    impl Encode for Sig {
        #[inline]
        fn encode<E: Encoder>(&self, e: &mut E) -> Res {
            SigRef { v: &self.v, r: self.r, s: self.s }.encode(e)
        }
    }
    #[repr(C)] pub struct Block { pub tx: Vec<u8>, pub rest: [u64; 35] }
    impl Encode for Block { #[inline(never)] fn encode<E: Encoder>(&self, e: &mut E) -> Res { black_box(self as *const _); varint_u64(e.writer(), black_box(2)) } }
    #[repr(C)] pub struct BlockHeader(pub [u64; 12]);
    impl Encode for BlockHeader { #[inline(never)] fn encode<E: Encoder>(&self, e: &mut E) -> Res { black_box(self as *const _); varint_u64(e.writer(), black_box(3)) } }
    #[repr(C)] pub struct TcVote(pub [u64; 19]);
    impl Encode for TcVote { #[inline(never)] fn encode<E: Encoder>(&self, e: &mut E) -> Res { black_box(self as *const _); varint_u64(e.writer(), black_box(4)) } }
    #[repr(C)] pub struct Status(pub [u64; 21]);
    impl Encode for Status { #[inline(never)] fn encode<E: Encoder>(&self, e: &mut E) -> Res { black_box(self as *const _); varint_u64(e.writer(), black_box(5)) } }
    #[repr(C)] pub struct Qc(pub [u64; 13]);
    impl Encode for Qc { #[inline(never)] fn encode<E: Encoder>(&self, e: &mut E) -> Res { black_box(self as *const _); varint_u64(e.writer(), black_box(6)) } }
    #[repr(C)] pub struct Tc { pub v: Vec<u8>, pub pad: u64 }
    impl Encode for Tc { #[inline(never)] fn encode<E: Encoder>(&self, e: &mut E) -> Res { black_box(self as *const _); varint_u64(e.writer(), black_box(7)) } }
    #[repr(C)] pub struct Timeout(pub [u64; 3]);
    impl Encode for Timeout { #[inline(never)] fn encode<E: Encoder>(&self, e: &mut E) -> Res { black_box(self as *const _); varint_u64(e.writer(), black_box(8)) } }
    pub enum TcOrTimeout { Tc(Tc), Timeout(Timeout) }
    impl Encode for TcOrTimeout {
        #[inline]
        fn encode<E: Encoder>(&self, e: &mut E) -> Res {
            match self { TcOrTimeout::Tc(x) => x.encode(e), TcOrTimeout::Timeout(x) => x.encode(e) }
        }
    }
    #[repr(C)] pub struct PairRec(pub [u64; 12]);
    impl Encode for PairRec { #[inline(never)] fn encode<E: Encoder>(&self, e: &mut E) -> Res { black_box(self as *const _); varint_u64(e.writer(), black_box(9)) } }
    #[repr(C)] pub struct Signed<T> { pub payload: T, pub sig: Sig }
    impl<T: Encode> Encode for Signed<T> {
        #[inline]
        fn encode<E: Encoder>(&self, e: &mut E) -> Res { self.sig.encode(e)?; self.payload.encode(e)?; Ok(()) }
    }
    #[repr(C)] pub struct V1Data { pub qc: Qc, pub tc: TcOrTimeout, pub round: usize }
}

pub mod m_frame {
    use super::{m_types::*, *};
    pub enum Body7 {
        V0(Arc<Vec<u8>>),
        V1(V1Data),
        V2(Signed<Block>),
        V3(Signed<BlockHeader>),
        V4(Signed<TcVote>),
        V5(Signed<Status>),
        V6(PairRec),
    }
    impl Encode for Body7 {
        #[inline]
        fn encode<E: Encoder>(&self, e: &mut E) -> Res {
            match self {
                Body7::V0(x) => { 0u32.encode(e)?; x.encode(e)?; Ok(()) }
                Body7::V1(d) => { 1u32.encode(e)?; d.round.encode(e)?; d.qc.encode(e)?; d.tc.encode(e)?; Ok(()) }
                Body7::V2(x) => { 2u32.encode(e)?; x.encode(e)?; Ok(()) }
                Body7::V3(x) => { 3u32.encode(e)?; x.encode(e)?; Ok(()) }
                Body7::V4(x) => { 4u32.encode(e)?; x.encode(e)?; Ok(()) }
                Body7::V5(x) => { 5u32.encode(e)?; x.encode(e)?; Ok(()) }
                Body7::V6(p) => { 6u32.encode(e)?; p.encode(e)?; Ok(()) }
            }
        }
    }
    pub struct ForwardFrame { pub body: Body7, pub origin: [u8; 20] }
    impl Encode for ForwardFrame {
        fn encode<E: Encoder>(&self, e: &mut E) -> Res {
            self.origin.encode(e)?;
            self.body.encode(e)?;
            Ok(())
        }
    }
}

#[inline(never)]
pub fn go(x: &m_frame::ForwardFrame, e: &mut Sizer) -> Res {
    x.encode(e)
}
fn main() {
    black_box(go as *const ());
}
