use serde::ser::{SerializeMap, SerializeStruct};
use std::hint::black_box;
type Map<'a> = serde_json::ser::Compound<'a, &'a mut Vec<u8>, serde_json::ser::PrettyFormatter<'a>>;
#[inline(never)]
fn pma(m: &mut Map, n: i64) -> Result<(), serde_json::Error> {
    m.serialize_field("pma", &n)
}
#[inline(never)]
fn ownership(m: &mut Map, n: u64) -> Result<(), serde_json::Error> {
    m.serialize_field("o", &n)
}
fn main() {
    black_box(pma as fn(_, _) -> _);
    black_box(ownership as fn(_, _) -> _);
    black_box(Map::serialize_key::<str> as fn(_, _) -> _);
    black_box(Vec::<u64>::reserve as fn(&mut Vec<u64>, usize));
}
