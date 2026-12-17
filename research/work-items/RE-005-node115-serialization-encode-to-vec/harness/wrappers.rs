use size_model::*;
use std::hint::black_box;
#[global_allocator]
static ALLOC: jem_shim::JemShim = jem_shim::JemShim;
type R = Result<(), EncodeError>;
pub mod m_item {
    use super::*;
    #[repr(C)] pub struct Item(pub [u64; 47]);
    impl Encode for Item { #[inline(never)] fn encode<E: Encoder>(&self, e: &mut E) -> R { black_box(self as *const _); black_box(e as *mut E); varint_u64(e.writer(), black_box(1)) } }
    pub struct Blk(pub [u64; 50]);
    pub struct Page(pub [u64; 5]);
}
pub mod m_seq {
    use super::{m_item::*, *};
    pub struct Seq(pub Vec<Item>);
    impl Encode for Seq { fn encode<E: Encoder>(&self, e: &mut E) -> R { #[cfg(not(neg))] let s: &[Item] = &self.0; #[cfg(neg)] let s = &self.0; varint_usize(e.writer(), s.len())?; for x in s.iter() { x.encode(e)?; } Ok(()) } }
    pub struct Blks(pub Vec<Blk>);
    impl Encode for Blks { #[inline(never)] fn encode<E: Encoder>(&self, e: &mut E) -> R { black_box(self as *const _); black_box(e as *mut E); varint_u64(e.writer(), black_box(2)) } }
    pub struct Opt(pub Option<Blks>);
    impl Encode for Opt { fn encode<E: Encoder>(&self, e: &mut E) -> R { match &self.0 { None => 0u8.encode(e), Some(v) => { 1u8.encode(e)?; #[cfg(not(neg))] { v.encode(e)?; Ok(()) } #[cfg(neg)] { v.encode(e) } } } } }
}
#[inline(never)]
pub fn reserve_users_app(a: &mut Vec<u64>, b: &mut Vec<u32>, n: usize) { a.reserve(n); b.reserve(n + 1); }
pub mod keep { use super::*; #[inline(never)] pub fn f() { black_box(<u32 as Encode>::encode::<EncoderImpl<SizeWriter, Configuration>> as *const ()); black_box(<u32 as Encode>::encode::<EncoderImpl<VecWriter, Configuration>> as *const ()); black_box(<m_seq::Blks as Encode>::encode::<EncoderImpl<SizeWriter, Configuration>> as *const ()); black_box(<m_seq::Blks as Encode>::encode::<EncoderImpl<VecWriter, Configuration>> as *const ()); } }
fn main() {
    keep::f(); size_model::reserve_users(&mut vec![], &mut vec![], std::env::args().count());
    use m_seq::*;
    type F<T> = fn(&'static T, Configuration) -> Result<Vec<u8>, EncodeError>;
    black_box(encode_to_vec_ref::<Seq> as F<Seq> as *const ());
    black_box(encode_to_vec_ref::<Opt> as F<Opt> as *const ());
    reserve_users_app(&mut vec![], &mut vec![], std::env::args().count());
}
