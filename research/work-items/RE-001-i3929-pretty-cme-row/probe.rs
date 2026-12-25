use serde::{
    ser::{SerializeMap, SerializeStruct},
    Serialize, Serializer,
};
use std::hint::black_box;
#[derive(Serialize)]
struct Counter(u64);
struct Row {
    c: Counter,
    m: Counter,
    e: u64,
}
type Pretty<'a> =
    &'a mut serde_json::Serializer<serde_json::ser::Buf<'a>, serde_json::ser::PrettyFormatter<'a>>;
impl Row {
    fn emit(&self, s: Pretty) -> serde_json::Result<()> {
        let mut m = s.serialize_struct("Row", 3)?;
        m.serialize_field("c", &self.c)?;
        m.serialize_field("m", &self.m)?;
        m.serialize_field("e", &self.e)?;
        m.finish()
    }
}
fn main() {
    type Map<'a> = <Pretty<'a> as Serializer>::SerializeMap;
    black_box(<Map<'static> as SerializeMap>::serialize_entry::<str, Counter> as *const ());
    black_box(<Map<'static> as SerializeMap>::serialize_entry::<str, u64> as *const ());
    black_box(Row::emit as *const ());
    black_box(<Map<'static> as SerializeMap>::serialize_key::<str> as *const ());
}
