use serde::{
    ser::{SerializeMap, Serializer},
    Serialize,
};
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[derive(Default)]
struct Compact;
impl serde_json::ser::Formatter for Compact {}
type J<'a> = <&'a mut serde_json::Serializer<&'a mut Vec<u8>, Compact> as Serializer>::SerializeMap;
#[derive(Copy, Clone)]
enum Group {
    Na,
    NormalTpsl,
    PositionTpsl,
    P(u32),
}
impl Serialize for Group {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            Group::Na => s.serialize_unit_variant("GroupingSerde", 0, "na"),
            Group::NormalTpsl => s.serialize_unit_variant("GroupingSerde", 1, "normalTpsl"),
            Group::PositionTpsl => s.serialize_unit_variant("GroupingSerde", 2, "positionTpsl"),
            Group::P(p) => s.serialize_newtype_variant("GroupingSerde", 3, "p", p),
        }
    }
}
fn field(map: &mut J<'_>, key: &str, group: &Group) -> serde_json::Result<()> {
    map.compact_field(key, group)
}
fn main() {
    black_box(field as fn(_, _, _) -> _);
    black_box(serde_json::to_vec::<u32> as fn(&u32) -> _);
    black_box(serde_json::to_vec_pretty::<u32> as fn(&u32) -> _);
    black_box(J::serialize_entry::<str, u32> as fn(_, _, _) -> _);
    black_box(Vec::<u64>::reserve as fn(_, _));
}
