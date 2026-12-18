use size_model::*;
use std::hint::black_box;
#[global_allocator]
static ALLOC: jem_shim::JemShim = jem_shim::JemShim;
type R = Result<(), EncodeError>;
pub mod m_page {
    use super::*;
    pub struct Row(pub Box<[u8]>, pub Box<[u8]>);
    impl Encode for Row { fn encode<E: Encoder>(&self, e: &mut E) -> R { varint_u64(e.writer(), self.0.len() as u64)?; e.writer().write(&self.0)?; varint_u64(e.writer(), self.1.len() as u64)?; e.writer().write(&self.1)?; Ok(()) } }
    pub struct Rows(pub Vec<Row>);
    impl Encode for Rows { fn encode<E: Encoder>(&self, e: &mut E) -> R { let s: &[Row] = &self.0; varint_u64(e.writer(), s.len() as u64)?; for x in s.iter() { x.encode(e)?; } Ok(()) } }
    pub enum Batch { Rows(Rows), Done }
    impl Encode for Batch { fn encode<E: Encoder>(&self, e: &mut E) -> R { match self { Batch::Rows(v) => { 0u8.encode(e)?; v.encode(e)?; Ok(()) } Batch::Done => { 1u8.encode(e)?; Ok(()) } } } }
}
#[inline(never)]
pub fn reserve_users_app(a: &mut Vec<u64>, b: &mut Vec<u32>, n: usize) { a.reserve(n); b.reserve(n + 1); }
pub mod keep { use super::*; #[inline(never)] pub fn f() { black_box(<m_page::Rows as Encode>::encode::<EncoderImpl<SizeWriter, Configuration>> as *const ()); black_box(<m_page::Row as Encode>::encode::<EncoderImpl<VecWriter, Configuration>> as *const ()); black_box(<&m_page::Batch as Encode>::encode::<EncoderImpl<VecWriter, Configuration>> as *const ()); black_box(<u32 as Encode>::encode::<EncoderImpl<SizeWriter, Configuration>> as *const ()); black_box(<u32 as Encode>::encode::<EncoderImpl<VecWriter, Configuration>> as *const ()); } }
fn main() {
    keep::f(); size_model::reserve_users(&mut vec![], &mut vec![], std::env::args().count());
    black_box(encode_to_vec_val::<&m_page::Batch> as fn(&'static m_page::Batch, Configuration) -> Result<Vec<u8>, EncodeError> as *const ());
    reserve_users_app(&mut vec![], &mut vec![], std::env::args().count());
}
