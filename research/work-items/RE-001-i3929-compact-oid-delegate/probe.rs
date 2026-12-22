use serde::{ser::SerializeMap, Serialize, Serializer};
use std::hint::black_box;
fn main() {
    type Compact<'a> = &'a mut serde_json::Serializer<&'a mut Vec<u8>>;
    type Map<'a> = <Compact<'a> as Serializer>::SerializeMap;
    black_box(<Compact as Serializer>::serialize_u64 as *const ());
    black_box(serialize_entry_oid as *const ());
    black_box(<Map<'static> as SerializeMap>::serialize_entry::<str, Option<Trigger>> as *const ());
    black_box(<Map<'static> as SerializeMap>::serialize_entry::<str, Option<Detail>> as *const ());
    black_box(<Map<'static> as SerializeMap>::serialize_entry::<str, Option<Event>> as *const ());
    let mut buf = Vec::new();
    let mut ser = serde_json::Serializer::new(&mut buf);
    let _ = black_box(ser.collect_str(black_box("sample")));
    let _ = black_box(ser.serialize_str(black_box("entry")));
}
#[derive(Serialize)]
struct Trigger {
    px: u64,
    flag: bool,
}
#[derive(Serialize)]
struct Detail {
    a: u64,
    b: u32,
    flag: bool,
}
#[derive(Serialize)]
#[repr(C)]
struct Event {
    a: [u8; 29],
    flag: bool,
}
fn serialize_entry_oid(
    map: &mut serde_json::ser::Compound<&mut Vec<u8>, serde_json::ser::CompactFormatter>,
    key: &str,
    v: &u64,
) -> serde_json::Result<()> {
    map.oid_entry(key, v)
}
