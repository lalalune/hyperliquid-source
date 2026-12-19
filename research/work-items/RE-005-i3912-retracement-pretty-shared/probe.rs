// Probe for the indented-JSON retracement writer at 0x2915860 of node #115.
// Cell is a zero-sized, non-serialized aliasing control. Only the String is on the wire.
// Other and Third are build devices: they give the Px variant writer two more callers in the
// unit, as the SetBole and VoteGlobalAction writers of #115 call 0x2837720. Their names and
// keys are not claims about the node.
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
enum Other { A(u64), B(Px) }
impl Serialize for Other {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::A(v) => s.serialize_newtype_variant("Other", 0, "a", v),
            Self::B(v) => s.serialize_newtype_variant("Other", 1, "bb", v),
        }
    }
}
enum Third { C(Px), D(u32) }
impl Serialize for Third {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::C(v) => s.serialize_newtype_variant("Third", 0, "ccc", v),
            Self::D(v) => s.serialize_newtype_variant("Third", 1, "d", v),
        }
    }
}
fn main() {
    black_box(Other::serialize::<&mut serde_json::Serializer<&mut Vec<u8>, serde_json::ser::PrettyFormatter>> as *const ());
    black_box(Third::serialize::<&mut serde_json::Serializer<&mut Vec<u8>, serde_json::ser::PrettyFormatter>> as *const ());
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
