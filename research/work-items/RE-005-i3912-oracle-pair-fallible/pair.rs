use serde::{Serialize, Serializer};
use std::hint::black_box;
struct Pair(&'static str, (Option<String>, Option<String>));
impl Serialize for Pair {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_newtype_struct(self.0, &self.1)
    }
}
fn main() {
    black_box(rmp_serde::to_vec_named::<Pair> as fn(&_) -> _);
    black_box(rmp_serde::to_vec::<Pair> as fn(&_) -> _);
    black_box(rmp_serde::to_vec_named::<(u64, String)> as fn(&_) -> _);
    let mut words: Vec<u64> = black_box(Vec::new());
    words.reserve(black_box(10));
    black_box(words);
}
#[global_allocator]
static HEAP: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
