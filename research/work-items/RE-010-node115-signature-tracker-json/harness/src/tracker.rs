//! The tracker record and its named newtype, read by the same steps serde derives for them.
//!
//! The two `deserialize` functions are inline, which the derive cannot ask for. That is a build device: it puts them
//! into the codegen unit of the JSON reader, where the node's second reader copy has them.
use p05_json::{L1Map, UniqueKeyState};
use serde::de::{Deserialize, Deserializer, Error, MapAccess, SeqAccess, Visitor};
use std::{fmt, marker::PhantomData};

pub struct RawSignatureTracker<P, K: Ord, V: Ord, A: Ord, B: Ord, S> { pub name: String, pub hsc: P, pub i: L1Map<K, UniqueKeyState<V, A, B, S>> }
pub struct VoteTracker<P, K: Ord, V: Ord, A: Ord, B: Ord, S>(pub RawSignatureTracker<P, K, V, A, B, S>);

enum Field { Name, Hsc, I, Other }
struct FieldName;
impl Visitor<'_> for FieldName {
    type Value = Field;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("field identifier") }
    fn visit_u64<E: Error>(self, n: u64) -> Result<Field, E> { Ok(match n { 0 => Field::Name, 1 => Field::Hsc, 2 => Field::I, _ => Field::Other }) }
    fn visit_str<E: Error>(self, s: &str) -> Result<Field, E> { Ok(match s { "name" => Field::Name, "hsc" => Field::Hsc, "i" => Field::I, _ => Field::Other }) }
    fn visit_bytes<E: Error>(self, s: &[u8]) -> Result<Field, E> { Ok(match s { b"name" => Field::Name, b"hsc" => Field::Hsc, b"i" => Field::I, _ => Field::Other }) }
}
impl<'de> Deserialize<'de> for Field {
    #[inline]
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { d.deserialize_identifier(FieldName) }
}

struct Record<T>(PhantomData<T>);
struct Newtype<T>(PhantomData<T>);

macro_rules! readable {
    ($([$($head:tt)*] $body:tt)*) => { $(
        $($head)* where P: Deserialize<'de>, K: Deserialize<'de> + Ord, V: Deserialize<'de> + Ord, A: Deserialize<'de> + Ord, B: Deserialize<'de> + Ord, S: Deserialize<'de> $body
    )* };
}
readable! {
[impl<'de, P, K, V, A, B, S> Visitor<'de> for Record<RawSignatureTracker<P, K, V, A, B, S>>] {
    type Value = RawSignatureTracker<P, K, V, A, B, S>;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("struct RawSignatureTracker") }
    #[inline]
    fn visit_seq<Q: SeqAccess<'de>>(self, mut seq: Q) -> Result<Self::Value, Q::Error> {
        let name = match seq.next_element()? { Some(name) => name, None => return Err(Error::invalid_length(0, &"struct RawSignatureTracker with 3 elements")) };
        let hsc = match seq.next_element()? { Some(hsc) => hsc, None => return Err(Error::invalid_length(1, &"struct RawSignatureTracker with 3 elements")) };
        let i = match seq.next_element()? { Some(i) => i, None => return Err(Error::invalid_length(2, &"struct RawSignatureTracker with 3 elements")) };
        Ok(RawSignatureTracker { name, hsc, i })
    }
    #[inline]
    fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
        let mut name: Option<String> = None;
        let mut hsc: Option<P> = None;
        let mut i: Option<L1Map<K, UniqueKeyState<V, A, B, S>>> = None;
        while let Some(key) = map.next_key()? {
            match key {
                Field::Name => { if name.is_some() { return Err(Error::duplicate_field("name")); } name = Some(map.next_value()?); }
                Field::Hsc => { if hsc.is_some() { return Err(Error::duplicate_field("hsc")); } hsc = Some(map.next_value()?); }
                Field::I => { if i.is_some() { return Err(Error::duplicate_field("i")); } i = Some(map.next_value()?); }
                Field::Other => { let _ = map.next_value::<serde::de::IgnoredAny>()?; }
            }
        }
        let name = match name { Some(name) => name, None => missing("name")? };
        let hsc = match hsc { Some(hsc) => hsc, None => missing("hsc")? };
        let i = match i { Some(i) => i, None => missing("i")? };
        Ok(RawSignatureTracker { name, hsc, i })
    }
}
[impl<'de, P, K, V, A, B, S> Deserialize<'de> for RawSignatureTracker<P, K, V, A, B, S>] {
    #[inline]
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { d.deserialize_struct("RawSignatureTracker", &["name", "hsc", "i"], Record(PhantomData)) }
}
[impl<'de, P, K, V, A, B, S> Visitor<'de> for Newtype<VoteTracker<P, K, V, A, B, S>>] {
    type Value = VoteTracker<P, K, V, A, B, S>;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("tuple struct VoteTracker") }
    #[inline]
    fn visit_newtype_struct<D: Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> { Ok(VoteTracker(Deserialize::deserialize(d)?)) }
    #[inline]
    fn visit_seq<Q: SeqAccess<'de>>(self, mut seq: Q) -> Result<Self::Value, Q::Error> {
        match seq.next_element()? { Some(raw) => Ok(VoteTracker(raw)), None => Err(Error::invalid_length(0, &"tuple struct VoteTracker with 1 element")) }
    }
}
[impl<'de, P, K, V, A, B, S> Deserialize<'de> for VoteTracker<P, K, V, A, B, S>] {
    #[inline]
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { d.deserialize_newtype_struct("VoteTracker", Newtype(PhantomData)) }
}
}
/// What serde does for an absent field: optional values default, the types here report it.
#[inline]
fn missing<'de, T: Deserialize<'de>, E: Error>(field: &'static str) -> Result<T, E> {
    struct Missing<E>(&'static str, PhantomData<E>);
    impl<'de, E: Error> Deserializer<'de> for Missing<E> {
        type Error = E;
        #[inline]
        fn deserialize_any<V: Visitor<'de>>(self, _: V) -> Result<V::Value, E> { Err(E::missing_field(self.0)) }
        #[inline]
        fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, E> { visitor.visit_none() }
        serde::forward_to_deserialize_any! {
            bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string bytes byte_buf unit unit_struct
            newtype_struct seq tuple tuple_struct map struct enum identifier ignored_any
        }
    }
    T::deserialize(Missing(field, PhantomData))
}
