//! Names the visitor that `#[derive(Deserialize)]` hides inside a function.
//!
//! The readers of #115 are instances of `Deserializer::deserialize_struct` for
//! that visitor. `Capture` receives it and takes the address of the instance.
use super::*;
use serde::de::{DeserializeSeed, EnumAccess, Error as _, IntoDeserializer, VariantAccess};
use serde::forward_to_deserialize_any;

/// Holds the index of an enum variant. It is not a constant, so that every variant is compiled.
pub struct Capture(pub u64);
type Names = &'static [&'static str];

fn instance<V: Visitor<'static>>() -> Result<V::Value, Error> {
    black_box(<&'static mut Reader as serde::Deserializer<'static>>::deserialize_struct::<V> as fn(_, _, _, _) -> _);
    Err(Error::custom("x"))
}

impl serde::Deserializer<'static> for Capture {
    type Error = Error;
    fn deserialize_any<V: Visitor<'static>>(self, _: V) -> Result<V::Value, Error> { Err(Error::custom("x")) }
    fn deserialize_struct<V: Visitor<'static>>(self, _: &'static str, _: Names, _: V) -> Result<V::Value, Error> {
        instance::<V>()
    }
    fn deserialize_enum<V: Visitor<'static>>(self, _: &'static str, _: Names, v: V) -> Result<V::Value, Error> {
        v.visit_enum(self)
    }
    forward_to_deserialize_any! {
        <V: Visitor<'static>>
        bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string bytes byte_buf option unit
        unit_struct newtype_struct seq tuple tuple_struct map identifier ignored_any
    }
}
impl EnumAccess<'static> for Capture {
    type Error = Error;
    type Variant = Capture;
    fn variant_seed<S: DeserializeSeed<'static>>(self, s: S) -> Result<(S::Value, Capture), Error> {
        Ok((s.deserialize(IntoDeserializer::<Error>::into_deserializer(self.0))?, self))
    }
}
impl VariantAccess<'static> for Capture {
    type Error = Error;
    fn unit_variant(self) -> Result<(), Error> { Ok(()) }
    fn newtype_variant_seed<S: DeserializeSeed<'static>>(self, _: S) -> Result<S::Value, Error> {
        Err(Error::custom("x"))
    }
    fn tuple_variant<V: Visitor<'static>>(self, _: usize, _: V) -> Result<V::Value, Error> { Err(Error::custom("x")) }
    fn struct_variant<V: Visitor<'static>>(self, _: Names, _: V) -> Result<V::Value, Error> { instance::<V>() }
}

macro_rules! readers {
    ($($t:ty;)*) => {
        pub fn all() {
            $(std::hint::black_box(<$t as serde::Deserialize<'static>>::deserialize(crate::capture::Capture(std::hint::black_box(0))).is_ok());)*
        }
    };
}
pub(crate) use readers;
