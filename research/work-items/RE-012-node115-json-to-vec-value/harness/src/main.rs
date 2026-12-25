//! Company for serde_json::to_vec::<serde_json::Value> (node 0x1576a40). MIT.
use serde::{Serialize, Serializer};
use serde_json::Value;
use std::hint::black_box;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// A value written with collect_str, a second user of format_escaped_str_contents.
pub struct Shown(pub u64);
impl Serialize for Shown {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.collect_str(&self.0) }
}

#[inline(never)]
pub fn hashed_a(v: &Value) -> serde_json::Result<Vec<u8>> { serde_json::to_vec(v) }
#[inline(never)]
pub fn hashed_b(v: &Value) -> serde_json::Result<Vec<u8>> { serde_json::to_vec(v) }
#[inline(never)]
pub fn shown(v: &Shown) -> serde_json::Result<Vec<u8>> { serde_json::to_vec(v) }

fn main() {
    let v: Value = black_box(Value::Null);
    black_box(hashed_a(&v).ok());
    black_box(hashed_b(&v).ok());
    black_box(shown(&Shown(black_box(7))).ok());
}
