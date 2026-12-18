use std::hint::black_box;
use serde::ser::{SerializeStruct, SerializeMap};
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
type Map<'a> = serde_json::ser::Compound<'a, &'a mut Vec<u8>, serde_json::ser::PrettyFormatter<'a>>;
#[inline(never)]
fn nonce(m: &mut Map, n: u64) -> Result<(), serde_json::Error> {
    m.serialize_field("nonce", &n)
}
fn main() {
    black_box(nonce as fn(_, _) -> _);
    black_box(Map::serialize_key::<str> as fn(_, _) -> _);
    black_box(Vec::<u64>::reserve as fn(&mut Vec<u64>, usize));
}
