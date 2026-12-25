//! Keys, times and the sequenced map that the user table is stored in.
use serde::de::{self, Deserialize, Deserializer, SeqAccess, Visitor};
use std::fmt;
use std::hash::{BuildHasher, Hash};
use std::marker::PhantomData;

/// A 20-byte account address; the hexadecimal reader is not modelled.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct User(pub [u8; 20]);
impl<'de> Deserialize<'de> for User {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Hex<'a>(&'a mut [u8]);
        impl Visitor<'_> for Hex<'_> {
            type Value = usize;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { write!(f, "a hex string of {}", self.0.len()) }
            fn visit_str<E: de::Error>(self, s: &str) -> Result<usize, E> { fill(s, self.0).map_err(E::custom) }
        }
        let mut b = [0; 20];
        d.deserialize_str(Hex(&mut b))?;
        Ok(User(b))
    }
}
#[inline(never)]
fn fill(s: &str, b: &mut [u8]) -> Result<usize, &'static str> { std::hint::black_box((s, b)); std::hint::black_box(Ok(1)) }

/// A point in time. The date and time type has to be the one of chrono: a stand-in with the same layout gives other stack slots.
#[derive(serde::Deserialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)] #[serde(rename = "Time")] pub struct InnerTime(chrono::NaiveDateTime);
#[derive(serde::Deserialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)] pub struct Time(InnerTime);

/// serde's preallocation bound: at most 1 MiB of rows.
pub fn cautious<T>(hint: Option<usize>) -> usize {
    std::cmp::min(hint.unwrap_or(0), (1024 * 1024) / std::mem::size_of::<T>())
}
/// An insertion-ordered map stored as a sequence of pairs; a repeated key is an error.
pub struct SeqMap<K, V, S = std::hash::RandomState>(pub indexmap::IndexMap<K, V, S>);
impl<K, V, S: Default> Default for SeqMap<K, V, S> { fn default() -> Self { SeqMap(indexmap::IndexMap::default()) } }
impl<'de, K: Deserialize<'de> + Eq + Hash, V: Deserialize<'de>, S: Default + BuildHasher> Deserialize<'de> for SeqMap<K, V, S> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Pairs<K, V, S>(PhantomData<(K, V, S)>);
        impl<'de, K: Deserialize<'de> + Eq + Hash, V: Deserialize<'de>, S: Default + BuildHasher> Visitor<'de> for Pairs<K, V, S> {
            type Value = SeqMap<K, V, S>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { write!(f, "a sequenced map") }
            fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<SeqMap<K, V, S>, A::Error> {
                let mut map = indexmap::IndexMap::with_capacity_and_hasher(cautious::<(K, V)>(a.size_hint()), S::default());
                while let Some((k, v)) = a.next_element()? {
                    if map.insert(k, v).is_some() { return Err(de::Error::custom("duplicate key".to_string())); }
                }
                Ok(SeqMap(map))
            }
        }
        d.deserialize_seq(Pairs(PhantomData))
    }
}
