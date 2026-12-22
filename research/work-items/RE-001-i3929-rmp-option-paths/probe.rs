use serde::{ser::SerializeStruct, Serializer};
use std::hint::black_box;
#[inline(never)]
fn field_p<S: SerializeStruct>(s: &mut S, o: Option<u32>) -> Result<(), S::Error> {
    s.serialize_field("P", &o)
}
type Rmp = rmp_serde::Serializer<Vec<u8>>;
fn row(s: &mut Rmp, v: Option<u32>) -> Result<(), rmp_serde::encode::Error> {
    let mut m = s.serialize_struct("Row", 1)?;
    field_p(&mut m, v)?;
    m.end()
}
#[inline(never)]
fn field_b<S: SerializeStruct>(s: &mut S, o: &Option<Builder>) -> Result<(), S::Error> {
    s.serialize_field("b", o)
}
fn row_b(s: &mut Rmp, v: &Option<Builder>) -> Result<(), rmp_serde::encode::Error> {
    let mut m = s.serialize_struct("Row", 1)?;
    field_b(&mut m, v)?;
    m.end()
}
#[inline(never)]
fn field_owned<S: SerializeStruct>(mut s: S, v: Option<u32>) -> Result<(), S::Error> {
    s.serialize_field("P", &v)
}
fn owned(s: &mut Rmp, v: Option<u32>) -> Result<(), rmp_serde::encode::Error> {
    field_owned(s.serialize_struct("Row", 1)?, v)
}
fn main() {
    black_box(owned as *const ());
    black_box(row as *const ());
    black_box(row_b as *const ());
    black_box(<&mut Rmp as Serializer>::serialize_u64 as *const ());
}
#[derive(serde::Serialize)]
struct Builder {
    b: String,
    f: u64,
}
