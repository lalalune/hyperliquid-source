// SPDX-License-Identifier: MIT
use serde::{ser::SerializeTupleStruct, Serialize, Serializer};
pub struct Pair(String, String);
impl Serialize for Pair {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut row = s.serialize_tuple_struct("Pair", 2)?;
        row.serialize_field(&self.0)?;
        row.serialize_field(&self.1)?;
        row.end()
    }
}
pub struct Named(&'static str, Vec<Pair>);
impl Serialize for Named {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        std::hint::black_box(S::serialize_newtype_struct::<Vec<Pair>> as fn(_, _, _) -> _);
        s.serialize_newtype_struct(self.0, &self.1)
    }
}
#[no_mangle]
pub fn encode(value: &Named) -> Result<Vec<u8>, rmp_serde::encode::Error> {
    rmp_serde::to_vec(value)
}
#[no_mangle]
pub fn other(value: &(String, String, u64)) -> Result<Vec<u8>, rmp_serde::encode::Error> {
    rmp_serde::to_vec(value)
}
#[no_mangle]
pub fn owned(
    value: &(String, String, u64),
    s: &mut rmp_serde::Serializer<Vec<u8>>,
) -> Result<(), rmp_serde::encode::Error> {
    value.serialize(s)
}
#[no_mangle]
pub fn reserve(v: &mut Vec<u64>, n: usize) {
    v.reserve(n)
}
fn main() {
    std::hint::black_box((encode, other, owned, reserve));
}
