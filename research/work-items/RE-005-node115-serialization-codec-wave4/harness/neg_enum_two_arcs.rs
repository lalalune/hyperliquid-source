//! Negative control: EnumTwoArcs without Option wrapper on txs (must NOT match 0x4fb5ce0).
use bincode_model::*;
use std::hint::black_box;
use std::sync::Arc;

pub mod m_types {
    use super::*;
    #[repr(C)] pub struct SigRef<'a> { pub r: [u64; 4], pub s: [u64; 4], pub v: &'a u8 }
    impl Encode for SigRef<'_> { #[inline(never)] fn encode<E: Encoder>(&self, e: &mut E) -> Res { black_box(self as *const _); varint_u64(e.writer(), black_box(1)) } }
    #[repr(C)] pub struct Sig { pub r: [u64; 4], pub s: [u64; 4], pub v: u8 }
    impl Encode for Sig { #[inline] fn encode<E: Encoder>(&self, e: &mut E) -> Res { SigRef { v: &self.v, r: self.r, s: self.s }.encode(e) } }
    #[repr(C)] pub struct Block { pub tx: Vec<u8>, pub rest: [u64; 35] }
    impl Encode for Block { #[inline(never)] fn encode<E: Encoder>(&self, e: &mut E) -> Res { black_box(self as *const _); varint_u64(e.writer(), black_box(2)) } }
    #[repr(C)] pub struct Signed<T> { pub payload: T, pub sig: Sig }
    impl<T: Encode> Encode for Signed<T> { #[inline] fn encode<E: Encoder>(&self, e: &mut E) -> Res { self.sig.encode(e)?; self.payload.encode(e)?; Ok(()) } }
    #[repr(C)] pub struct OptParent(pub [u64; 10]);
    impl Encode for OptParent { #[inline(never)] fn encode<E: Encoder>(&self, e: &mut E) -> Res { black_box(self as *const _); varint_u64(e.writer(), black_box(3)) } }
    #[repr(C)] pub struct MainBox { pub header: Signed<Block>, pub opt: OptParent }
    impl Encode for MainBox { #[inline] fn encode<E: Encoder>(&self, e: &mut E) -> Res { self.header.encode(e)?; self.opt.encode(e)?; Ok(()) } }
    #[repr(C)] pub struct TxVec(pub [u64; 4]);
    impl Encode for TxVec { #[inline(never)] fn encode<E: Encoder>(&self, e: &mut E) -> Res { black_box(self as *const _); varint_u64(e.writer(), black_box(4)) } }
    #[repr(C)] pub struct ArcMainAndTxs { pub main: Arc<MainBox>, pub txs: Arc<TxVec> }
    impl Encode for ArcMainAndTxs { #[inline] fn encode<E: Encoder>(&self, e: &mut E) -> Res { self.main.encode(e)?; self.txs.encode(e)?; Ok(()) } }
    pub enum NegEnumTwoArcs { A(ArcMainAndTxs), B(Arc<Vec<u8>>) }
    impl Encode for NegEnumTwoArcs {
        #[inline]
        fn encode<E: Encoder>(&self, e: &mut E) -> Res {
            match self {
                NegEnumTwoArcs::A(a) => { 0u32.encode(e)?; a.encode(e)?; Ok(()) }
                NegEnumTwoArcs::B(b) => { 1u32.encode(e)?; b.encode(e)?; Ok(()) }
            }
        }
    }
}

#[inline(never)]
pub fn go_neg_enum(x: &&m_types::NegEnumTwoArcs, e: &mut VecEnc) -> Res {
    x.encode(e)
}
fn main() {
    black_box(go_neg_enum as *const ());
}
