//! Negative control: MainBox encoding opt before header (must NOT match 0x5822c50).
use bincode_fork::*;
use std::hint::black_box;
use std::sync::Arc;

#[global_allocator]
static ALLOC: jem_shim::JemShim = jem_shim::JemShim;

pub mod m_types {
    use super::*;
    #[repr(C)] pub struct SigRef<'a> { pub r: [u64; 4], pub s: [u64; 4], pub v: &'a u8 }
    impl Encode for SigRef<'_> { #[inline(never)] fn encode<E: Encoder>(&self, e: &mut E) -> Result<(), EncodeError> { black_box(self as *const _); varint_u64(e.writer(), black_box(1)) } }
    #[repr(C)] pub struct Sig { pub r: [u64; 4], pub s: [u64; 4], pub v: u8 }
    impl Encode for Sig { #[inline] fn encode<E: Encoder>(&self, e: &mut E) -> Result<(), EncodeError> { SigRef { v: &self.v, r: self.r, s: self.s }.encode(e) } }
    #[repr(C)] pub struct Block { pub tx: Vec<u8>, pub rest: [u64; 35] }
    impl Encode for Block { #[inline(never)] fn encode<E: Encoder>(&self, e: &mut E) -> Result<(), EncodeError> { black_box(self as *const _); varint_u64(e.writer(), black_box(2)) } }
    #[repr(C)] pub struct Signed<T> { pub payload: T, pub sig: Sig }
    impl<T: Encode> Encode for Signed<T> { #[inline] fn encode<E: Encoder>(&self, e: &mut E) -> Result<(), EncodeError> { self.sig.encode(e)?; self.payload.encode(e)?; Ok(()) } }
    #[repr(C)] pub struct OptParent(pub [u64; 10]);
    impl Encode for OptParent { #[inline(never)] fn encode<E: Encoder>(&self, e: &mut E) -> Result<(), EncodeError> { black_box(self as *const _); varint_u64(e.writer(), black_box(3)) } }
    #[repr(C)] pub struct NegMainBox { pub header: Signed<Block>, pub opt: OptParent }
    impl Encode for NegMainBox { #[inline] fn encode<E: Encoder>(&self, e: &mut E) -> Result<(), EncodeError> { self.opt.encode(e)?; self.header.encode(e)?; Ok(()) } }
}

fn main() {
    let f1: fn(&'static Arc<m_types::NegMainBox>, Configuration) -> Result<Vec<u8>, EncodeError> =
        encode_to_vec_ref::<Arc<m_types::NegMainBox>>;
    black_box(f1 as *const ());
}
