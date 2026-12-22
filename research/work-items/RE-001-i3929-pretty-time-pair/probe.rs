use serde::{ser::SerializeMap, Serialize, Serializer};
use std::hint::black_box;
#[derive(Serialize)]
struct Until {
    until: chrono::NaiveDateTime,
    required_matches: Vec<String>,
}
#[derive(Serialize)]
struct Seen {
    code_location: String,
    last_seen_before: chrono::NaiveDateTime,
}
fn main() {
    type Pretty<'a> =
        &'a mut serde_json::Serializer<&'a mut Vec<u8>, serde_json::ser::PrettyFormatter<'a>>;
    type Map<'a> = <Pretty<'a> as Serializer>::SerializeMap;
    black_box(<Map<'static> as SerializeMap>::serialize_entry::<str, String> as *const ());
    black_box(<Map<'static> as SerializeMap>::serialize_entry::<str, Vec<String>> as *const ());
    black_box(<Until as Serialize>::serialize::<Pretty<'static>> as *const ());
    black_box(<Seen as Serialize>::serialize::<Pretty<'static>> as *const ());
    black_box(<Map<'static> as SerializeMap>::serialize_key::<str> as *const ());
}
