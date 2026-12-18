use serde::{Serialize, Serializer};
use std::hint::black_box;
#[derive(Serialize)]
struct Text(String);
struct Variant(&'static str, u32, &'static str, Option<Text>);
impl Serialize for Variant {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_newtype_variant(self.0, self.1, self.2, &self.3)
    }
}
fn main() {
    black_box(rmp_serde::to_vec::<Variant> as fn(&_) -> _);
    black_box(rmp_serde::to_vec_named::<Variant> as fn(&_) -> _);
    black_box(rmp_serde::to_vec::<(u64, String)> as fn(&_) -> _);
    let mut words: Vec<u64> = black_box(Vec::new());
    words.reserve(black_box(10));
    black_box(words);
}
#[global_allocator]
static HEAP: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
