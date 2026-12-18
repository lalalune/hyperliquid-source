use serde::{Serialize, Serializer};
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[inline(never)]
fn prefixed(bytes: &[u8]) -> String {
    const_hex::encode_prefixed(bytes)
}
#[inline(never)]
fn write_text<S: Serializer>(b: &[u8], s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(&prefixed(b))
}
struct Data {
    bytes: Vec<u8>,
    shared: usize,
}
impl Serialize for Data {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        write_text(&self.bytes, s)
    }
}
#[derive(Serialize)]
struct Message<'a> {
    token: String,
    amount: String,
    data: &'a Data,
    nonce: u64,
}
fn pretty(m: &Message) -> serde_json::Result<Vec<u8>> {
    serde_json::to_vec_pretty(m)
}
fn grow(dest: &mut Vec<u64>, more: &[u64]) {
    dest.extend_from_slice(more)
}
fn main() {
    black_box(pretty as fn(&_) -> _);
    black_box(grow as fn(&mut _, &_));
    black_box(
        write_text::<&mut serde_json::Serializer<&mut Vec<u8>, serde_json::ser::PrettyFormatter>>
            as *const (),
    );
}
