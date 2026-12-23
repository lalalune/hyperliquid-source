use serde::{ser::SerializeMap, Serialize, Serializer};
use std::hint::black_box;
struct Date(chrono::NaiveDate);
impl Serialize for Date {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(s)
    }
}
#[derive(Default, Serialize)]
struct Data {
    #[serde(with = "indexmap::map::serde_seq")]
    user_to_data: indexmap::IndexMap<[u8; 20], [u64; 10]>,
}
#[derive(Default, Serialize)]
struct Other {
    a: String,
    b: Vec<u32>,
    c: Option<[u8; 3]>,
    d: Vec<u8>,
    e: u64,
    f: u32,
    g: [String; 2],
    h: Vec<u64>,
}
fn main() {
    let mut v = Vec::new();
    let mut w = serde_json::Serializer::pretty(&mut v);
    let f = <Data as Serialize>::serialize::<
        &mut serde_json::Serializer<&mut Vec<u8>, serde_json::ser::PrettyFormatter>,
    > as fn(_, _) -> Result<(), serde_json::Error>;
    black_box(f)(black_box(&Data::default()), black_box(&mut w)).unwrap();
    black_box(Other::default()).serialize(&mut w).unwrap();
    black_box(w);

    type Pretty<'a> =
        &'a mut serde_json::Serializer<&'a mut Vec<u8>, serde_json::ser::PrettyFormatter<'a>>;
    type Map<'a> = <Pretty<'a> as Serializer>::SerializeMap;
    black_box(<Map<'static> as SerializeMap>::serialize_entry::<str, Option<Date>> as *const ());
}
