use serde::{
    ser::{SerializeMap, SerializeStruct},
    Serializer,
};
use serde_json::ser::PrettyFormatter;
#[path = "../../../research/work-items/RE-001-node115-l1map-sampler/jem.rs"]
mod jem;
type J<'a> = serde_json::Serializer<&'a mut Vec<u8>, PrettyFormatter<'a>>;
type Fields<'a> = <&'a mut J<'a> as Serializer>::SerializeStruct;
#[inline(never)]
pub fn pma(m: &mut Fields, v: i64) -> serde_json::Result<()> {
    m.serialize_field("pma", &v)
}
fn main() {
    std::hint::black_box(pma as *const ());
    std::hint::black_box(<Fields as SerializeMap>::serialize_key::<str> as *const ());
    std::hint::black_box(Vec::<u64>::reserve as *const ());
}
