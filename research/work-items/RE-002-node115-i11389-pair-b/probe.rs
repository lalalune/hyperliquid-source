use rmp_serde::decode::Error;
use serde::de::value::{I8Deserializer, U8Deserializer};
use serde::{__private229::de::TaggedContentVisitor, Deserializer};
type Visitor = TaggedContentVisitor<u8>;
type Value = <Visitor as serde::de::Visitor<'static>>::Value;
#[no_mangle]
pub static UNSIGNED: fn(U8Deserializer<Error>, Visitor) -> Result<Value, Error> =
    U8Deserializer::<Error>::deserialize_any::<Visitor>;
#[no_mangle]
pub static SIGNED: fn(I8Deserializer<Error>, Visitor) -> Result<Value, Error> =
    I8Deserializer::<Error>::deserialize_any::<Visitor>;

#[no_mangle]
pub static FORMAT: fn(std::fmt::Arguments<'static>) -> Error =
    <Error as serde::de::Error>::custom::<std::fmt::Arguments>;
fn main() {
    std::hint::black_box(UNSIGNED);
    std::hint::black_box(SIGNED);
    std::hint::black_box(FORMAT);
}
