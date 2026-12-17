// Cell is a zero-sized, non-serialized aliasing control. Only the String is on the wire.
use serde::{Serialize, Serializer};
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[derive(Serialize)]
#[serde(transparent)]
struct Pct(String, #[serde(skip)] std::cell::Cell<()>);
#[derive(Serialize)]
#[serde(transparent)]
struct Px(String, #[serde(skip)] std::cell::Cell<()>);
enum Retracement {
    Pct(Pct),
    Px(Px),
}
impl Serialize for Retracement {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Pct(v) => s.serialize_newtype_variant("RetracementWire", 0, "pct", v),
            Self::Px(v) => s.serialize_newtype_variant("RetracementWire", 1, "px", v),
        }
    }
}
struct Displayed(u64);
impl Serialize for Displayed {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(&self.0)
    }
}
fn main() {
    black_box(Retracement::serialize::<&mut serde_json::Serializer<&mut Vec<u8>>> as *const ());
    black_box(
        Retracement::serialize::<
            &mut serde_json::Serializer<&mut Vec<u8>, serde_json::ser::PrettyFormatter>,
        > as *const (),
    );
    black_box(serde_json::to_vec::<Displayed> as fn(&_) -> _);
    black_box(serde_json::to_vec_pretty::<Displayed> as fn(&_) -> _);
    black_box(Vec::<u64>::reserve as fn(&mut _, usize));
    black_box(Vec::<u8>::reserve as fn(&mut _, usize));
}
