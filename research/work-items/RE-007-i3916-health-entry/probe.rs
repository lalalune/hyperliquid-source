#![allow(dead_code)]
use serde::{ser::SerializeMap, Serialize, Serializer};
use std::hint::black_box;
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
enum Status {
    FullLiquidatable,
    PartialLiquidatable,
    AtRisk,
    Healthy,
}
struct Field(Status);
impl Serialize for Field {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(s)
    }
}
fn main() {
    let mut buf = Vec::new();
    let mut ser = serde_json::Serializer::new(&mut buf);
    let _ = black_box(ser.collect_str(black_box("sample")));
    let _ = black_box(ser.serialize_str(black_box("entry")));
    type Compact<'a> = &'a mut serde_json::Serializer<&'a mut Vec<u8>>;
    type Map<'a> = <Compact<'a> as Serializer>::SerializeMap;
    black_box(<Map<'static> as SerializeMap>::serialize_entry::<str, Option<Field>> as *const ());
}
