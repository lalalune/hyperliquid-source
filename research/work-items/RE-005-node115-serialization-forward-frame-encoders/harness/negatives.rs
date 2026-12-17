//! Structural negative-control harnesses for RE-005 forward-frame encoders (must NOT match target FDEs).
use bincode_model::*;
use std::hint::black_box;
use std::sync::Arc;

#[repr(C)] pub struct SigRef<'a> { pub r: [u64; 4], pub s: [u64; 4], pub v: &'a u8 }
impl Encode for SigRef<'_> { #[inline(never)] fn encode<E: Encoder>(&self, e: &mut E) -> Res { black_box(self as *const _); varint_u64(e.writer(), black_box(1)) } }
#[repr(C)] pub struct Sig { pub r: [u64; 4], pub s: [u64; 4], pub v: u8 }
/// Negative: evaluates `r` before `v` in struct literal.
impl Encode for Sig { #[inline] fn encode<E: Encoder>(&self, e: &mut E) -> Res { SigRef { r: self.r, s: self.s, v: &self.v }.encode(e) } }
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
impl Encode for TcOrTimeout { #[inline] fn encode<E: Encoder>(&self, e: &mut E) -> Res { match self { TcOrTimeout::Tc(x) => x.encode(e), TcOrTimeout::Timeout(x) => x.encode(e) } } }
#[repr(C)] pub struct PairRec(pub [u64; 12]);
impl Encode for PairRec { #[inline(never)] fn encode<E: Encoder>(&self, e: &mut E) -> Res { black_box(self as *const _); varint_u64(e.writer(), black_box(9)) } }
#[repr(C)] pub struct PairMainSecond(pub [u64; 2]);
impl Encode for PairMainSecond { #[inline(never)] fn encode<E: Encoder>(&self, e: &mut E) -> Res { black_box(self as *const _); varint_u64(e.writer(), black_box(10)) } }
#[repr(C)] pub struct Signed<T> { pub payload: T, pub sig: Sig }
impl<T: Encode> Encode for Signed<T> { #[inline] fn encode<E: Encoder>(&self, e: &mut E) -> Res { self.sig.encode(e)?; self.payload.encode(e)?; Ok(()) } }
#[repr(C)] pub struct V1Data { pub qc: Qc, pub tc: TcOrTimeout, pub round: usize }
impl Encode for V1Data { #[inline] fn encode<E: Encoder>(&self, e: &mut E) -> Res { self.round.encode(e)?; self.qc.encode(e)?; self.tc.encode(e)?; Ok(()) } }
#[repr(C)] pub struct PairRecInner { pub sig: Sig, pub y: usize, pub a: [u8; 20], pub b: [u8; 20], pub x: u32, pub c: [u8; 20] }
impl Encode for PairRecInner { #[inline] fn encode<E: Encoder>(&self, e: &mut E) -> Res { self.sig.encode(e)?; self.a.encode(e)?; self.b.encode(e)?; self.x.encode(e)?; self.y.encode(e)?; self.c.encode(e)?; Ok(()) } }
#[repr(C)] pub struct HashNum { pub h: [u8; 32], pub n: usize }
impl Encode for HashNum { #[inline] fn encode<E: Encoder>(&self, e: &mut E) -> Res { self.n.encode(e)?; self.h.encode(e)?; Ok(()) } }

pub enum NegBody7 { V0(Arc<Vec<u8>>), V1(V1Data), V2(Signed<Block>), V3(Signed<BlockHeader>), V4(Signed<TcVote>), V5(Signed<Status>), V6(PairRec) }
impl Encode for NegBody7 {
    #[inline]
    fn encode<E: Encoder>(&self, e: &mut E) -> Res {
        match self {
            NegBody7::V0(x) => { 0u32.encode(e)?; x.encode(e)?; Ok(()) }
            NegBody7::V1(d) => { 1u32.encode(e)?; d.encode(e)?; Ok(()) }
            NegBody7::V2(x) => { 2u32.encode(e)?; x.encode(e)?; Ok(()) }
            NegBody7::V3(x) => { 3u32.encode(e)?; x.encode(e)?; Ok(()) }
            NegBody7::V4(x) => { 4u32.encode(e)?; x.encode(e)?; Ok(()) }
            NegBody7::V5(x) => { 5u32.encode(e)?; x.encode(e)?; Ok(()) }
            NegBody7::V6(p) => { 6u32.encode(e)?; p.encode(e)?; Ok(()) }
        }
    }
}
pub struct NegForwardFrame { pub body: NegBody7, pub origin: [u8; 20] }
impl Encode for NegForwardFrame {
    #[inline(never)]
    fn encode<E: Encoder>(&self, e: &mut E) -> Res { self.origin.encode(e)?; self.body.encode(e)?; Ok(()) }
}

/// Negative control for 0x581dc30: omits the trailing [u8; 20] on V2.
pub enum NegBody9NoAddr { V0(Signed<Block>), V1(PairMainSecond), V2(Signed<BlockHeader>), V3(Signed<TcVote>), V4(V1Data), V5(Signed<Status>), V6(PairRecInner), V7(Arc<Vec<u8>>), V8(HashNum) }
impl Encode for NegBody9NoAddr {
    #[inline(never)]
    fn encode<E: Encoder>(&self, e: &mut E) -> Res {
        match self {
            NegBody9NoAddr::V0(x) => { 0u32.encode(e)?; x.encode(e)?; Ok(()) }
            NegBody9NoAddr::V1(x) => { 1u32.encode(e)?; x.encode(e)?; Ok(()) }
            NegBody9NoAddr::V2(x) => { 2u32.encode(e)?; x.encode(e)?; Ok(()) }
            NegBody9NoAddr::V3(x) => { 3u32.encode(e)?; x.encode(e)?; Ok(()) }
            NegBody9NoAddr::V4(d) => { 4u32.encode(e)?; d.encode(e)?; Ok(()) }
            NegBody9NoAddr::V5(x) => { 5u32.encode(e)?; x.encode(e)?; Ok(()) }
            NegBody9NoAddr::V6(x) => { 6u32.encode(e)?; x.encode(e)?; Ok(()) }
            NegBody9NoAddr::V7(x) => { 7u32.encode(e)?; x.encode(e)?; Ok(()) }
            NegBody9NoAddr::V8(x) => { 8u32.encode(e)?; x.encode(e)?; Ok(()) }
        }
    }
}

#[inline(never)] pub fn neg_ff(x: &NegForwardFrame, e: &mut Sizer) -> Res { x.encode(e) }
#[inline(never)] pub fn neg_b9(x: &NegBody9NoAddr, e: &mut Sizer) -> Res { x.encode(e) }
fn main() { black_box(neg_ff as *const ()); black_box(neg_b9 as *const ()); }
