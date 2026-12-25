//! Ask the existing Deserialize implementations for their schema and errors.
//! Does not read the capture or any target records.
use serde::de::{self, value, Deserialize, Deserializer, Visitor};
use std::fmt;

#[derive(Debug)]
pub struct Schema(pub &'static [&'static str]);

impl fmt::Display for Schema {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}", self.0)
    }
}

impl std::error::Error for Schema {}
impl de::Error for Schema {
    fn custom<T: fmt::Display>(msg: T) -> Self {
        panic!("unexpected schema error {msg}")
    }
}

struct SchemaQuery;
impl<'de> Deserializer<'de> for SchemaQuery {
    type Error = Schema;

    fn deserialize_any<V: Visitor<'de>>(self, _: V) -> Result<V::Value, Schema> {
        panic!("expected struct or enum")
    }
    fn deserialize_struct<V: Visitor<'de>>(
        self,
        _: &'static str,
        names: &'static [&'static str],
        _: V,
    ) -> Result<V::Value, Schema> {
        Err(Schema(names))
    }
    fn deserialize_enum<V: Visitor<'de>>(
        self,
        _: &'static str,
        names: &'static [&'static str],
        _: V,
    ) -> Result<V::Value, Schema> {
        Err(Schema(names))
    }
    serde::forward_to_deserialize_any! {
        bool i8 i16 i32 i64 u8 u16 u32 u64 f32 f64 char str string bytes byte_buf option
        unit unit_struct newtype_struct seq tuple tuple_struct map identifier ignored_any
    }
}

pub fn schema<T: Deserialize<'static>>() -> &'static [&'static str] {
    T::deserialize(SchemaQuery).err().unwrap().0
}

pub fn empty_sequence<T: Deserialize<'static>>() -> value::Error {
    T::deserialize(value::SeqDeserializer::new(std::iter::empty::<u8>()))
        .err()
        .unwrap()
}
