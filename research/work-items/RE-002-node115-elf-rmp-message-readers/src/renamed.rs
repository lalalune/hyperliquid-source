//! A second user of every newtype reader, with another name. In #115 the
//! name is an argument of those functions and not a constant in them.
use super::*;
use serde::de::{DeserializeSeed, Error as _, IntoDeserializer, MapAccess, Visitor};
use serde::{forward_to_deserialize_any, Deserializer};

pub struct Renamed(pub &'static mut Reader, pub &'static str);
type Names = &'static [&'static str];

impl Deserializer<'static> for Renamed {
    type Error = Error;
    fn deserialize_any<V: Visitor<'static>>(self, _: V) -> Result<V::Value, Error> { Err(Error::custom("x")) }
    fn deserialize_newtype_struct<V: Visitor<'static>>(self, _: &'static str, v: V) -> Result<V::Value, Error> {
        self.0.deserialize_newtype_struct(self.1, v)
    }
    fn deserialize_struct<V: Visitor<'static>>(self, _: &'static str, _: Names, v: V) -> Result<V::Value, Error> {
        v.visit_map(self)
    }
    fn deserialize_option<V: Visitor<'static>>(self, v: V) -> Result<V::Value, Error> { v.visit_some(self) }
    forward_to_deserialize_any! {
        <V: Visitor<'static>>
        bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string bytes byte_buf unit
        unit_struct seq tuple tuple_struct map enum identifier ignored_any
    }
}
/// Reaches every field.
impl MapAccess<'static> for Renamed {
    type Error = Error;
    fn next_key_seed<K: DeserializeSeed<'static>>(&mut self, k: K) -> Result<Option<K::Value>, Error> {
        k.deserialize(IntoDeserializer::<Error>::into_deserializer(black_box(0u64))).map(Some)
    }
    fn next_value_seed<K: DeserializeSeed<'static>>(&mut self, k: K) -> Result<K::Value, Error> {
        // Never run, so the reader is not used twice.
        k.deserialize(Renamed(unsafe { &mut *(self.0 as *mut _) }, self.1))
    }
}
