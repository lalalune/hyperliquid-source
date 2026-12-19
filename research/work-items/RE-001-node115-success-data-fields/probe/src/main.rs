use serde::{Serialize, Serializer};
use std::hint::black_box;
struct Address([u8; 20]);
impl Serialize for Address {
    #[inline]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        impl_serde::serialize::serialize_raw(&mut [0; 42], &self.0, s)
    }
}
use serde::ser::SerializeStruct;
type Writer = rmp_serde::Serializer<Vec<u8>>;
type Fields<'a> = <&'a mut Writer as Serializer>::SerializeStruct;
#[inline(never)]
fn data<T: Serialize>(mut fields: Fields<'_>, value: &T) -> Result<(), rmp_serde::encode::Error> {
    fields.serialize_field("data", value)
}
fn main() {
    let mut writer = Writer::new(Vec::new());
    data(
        black_box(&mut writer)
            .serialize_struct("Response", 1)
            .unwrap(),
        black_box(&Vec::<String>::new()),
    )
    .unwrap();
    data(
        black_box(&mut writer)
            .serialize_struct("Response", 1)
            .unwrap(),
        black_box(&Vec::<u64>::new()),
    )
    .unwrap();
    data(
        black_box(&mut writer)
            .serialize_struct("Response", 1)
            .unwrap(),
        black_box(&Address([0; 20])),
    )
    .unwrap();
    black_box(writer);
}
