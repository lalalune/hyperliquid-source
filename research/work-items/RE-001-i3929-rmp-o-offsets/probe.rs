use serde::{ser::SerializeStruct, Serializer};
use std::hint::black_box;
#[inline(never)]
fn field_o<S: SerializeStruct>(mut s: S, o: u64) -> Result<(), S::Error> {
    s.serialize_field("o", &o)
}
type Rmp = rmp_serde::Serializer<Vec<u8>>;
fn row(s: &mut Rmp, v: u64) -> Result<(), rmp_serde::encode::Error> {
    let m = s.serialize_struct("Row", 1)?;
    field_o(m, v)
}
fn main() {
    black_box(row as *const ());
    black_box(<&mut Rmp as Serializer>::serialize_u64 as *const ());
}
