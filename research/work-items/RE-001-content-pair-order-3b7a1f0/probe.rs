// MIT. Compile-only Serde Content sequence probes.
#![allow(dead_code)]
use serde::{
    __private229::de::{Content, ContentDeserializer},
    Deserialize,
};
#[cfg(json)]
use serde_json::Error;
#[path = "../RE-001-node115-l1map-sampler/jem.rs"]
mod jem;
#[derive(Deserialize)]
pub struct Unvalidated<T>(T);
#[derive(Deserialize)]
pub struct Key(String);
#[derive(Deserialize)]
pub enum Flag {
    A,
    B,
    C,
}
#[derive(Eq, PartialEq, PartialOrd, Ord)]
pub struct Keyword<T>(T);
impl<'de, T: Deserialize<'de>> Deserialize<'de> for Keyword<T> {
    #[inline(always)]
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Visitor<U>(std::marker::PhantomData<U>);
        impl<'de, U: Deserialize<'de>> serde::de::Visitor<'de> for Visitor<U> {
            type Value = Keyword<U>;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a keyword")
            }
            #[inline(never)]
            fn visit_newtype_struct<D2: serde::Deserializer<'de>>(
                self,
                d: D2,
            ) -> Result<Self::Value, D2::Error> {
                U::deserialize(d).map(Keyword)
            }
        }
        d.deserialize_newtype_struct("Keyword", Visitor(std::marker::PhantomData))
    }
}
#[cfg(shared)]
#[inline(never)]
pub fn read_key(data: Content<'_>) -> Result<K, Err> {
    Deserialize::deserialize(ContentDeserializer::new(data))
}
macro_rules! probe {
    ($($id:ident $ty:ty;)*) => {
      $(
       #[inline(never)]
       #[no_mangle]
       pub fn $id(data:Content<'_>)->Result<Vec<$ty>,Err>{
         Vec::deserialize(ContentDeserializer::new(data))
       }
      )*
      fn main(){
          #[cfg(shared)]
          std::hint::black_box((read_key as *const (), read_value as *const ()));
          std::hint::black_box(($($id as *const (),)*));
      }
    }
}
#[cfg(json)]
type Err = Error;
#[cfg(rmp)]
type Err = rmp_serde::decode::Error;
type K = Keyword<Unvalidated<Key>>;
probe! {
 first (K,Value);
 third (Unvalidated<Key>,Flag);
 fourth (Key,Flag);
 fifth (String,Flag);
}

#[cfg(shared)]
#[inline(never)]
pub fn read_value(data: Content<'_>) -> Result<Value, Err> {
    Deserialize::deserialize(ContentDeserializer::new(data))
}

#[cfg(all(text, shared))]
type Value = Keyword<Key>;
#[cfg(all(scalar, shared))]
type Value = Scalar;
#[cfg(all(text, not(shared)))]
type Value = Unvalidated<Key>;
#[cfg(all(scalar, not(shared)))]
type Value = Flag;
#[derive(Deserialize)]
#[serde(field_identifier)]
enum Field {
    A,
    B,
    C,
}
pub enum Scalar {
    A,
    B,
    C,
}
impl<'de> Deserialize<'de> for Scalar {
    #[inline(always)]
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = Scalar;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("enum Scalar")
            }
            fn visit_enum<A: serde::de::EnumAccess<'de>>(self, a: A) -> Result<Scalar, A::Error> {
                use serde::de::VariantAccess;
                let (tag, v) = a.variant::<Field>()?;
                v.unit_variant()?;
                Ok(match tag {
                    Field::A => Scalar::A,
                    Field::B => Scalar::B,
                    Field::C => Scalar::C,
                })
            }
        }
        d.deserialize_enum("Scalar", &["A", "B", "C"], Visitor)
    }
}
