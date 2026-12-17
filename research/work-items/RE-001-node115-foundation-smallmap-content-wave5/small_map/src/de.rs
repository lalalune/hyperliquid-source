use super::{build, SmallMap};
use serde::de::{Deserialize, Deserializer, Error, MapAccess, SeqAccess, Visitor};
use std::{cmp, fmt, marker::PhantomData, mem};

pub struct MapVisitor<K, V>(PhantomData<(K, V)>);

#[inline]
fn cautious<T>(hint: Option<usize>) -> usize {
    const MAX_PREALLOC_BYTES: usize = 1024 * 1024;
    if mem::size_of::<T>() == 0 {
        0
    } else {
        cmp::min(hint.unwrap_or(0), MAX_PREALLOC_BYTES / mem::size_of::<T>())
    }
}

impl<'de, K: Deserialize<'de> + Ord, V: Deserialize<'de>> Visitor<'de> for MapVisitor<K, V> {
    type Value = SmallMap<K, V>;

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("a map or a sequence of tuples")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut access: A) -> Result<Self::Value, A::Error> {
        let mut pairs = Vec::with_capacity(cautious::<(K, V)>(access.size_hint()));
        while let Some(pair) = access.next_element::<(K, V)>()? {
            pairs.push(pair);
        }
        build(pairs).ok_or_else(|| Error::custom("duplicate key"))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut access: A) -> Result<Self::Value, A::Error> {
        let mut pairs = Vec::with_capacity(cautious::<(K, V)>(access.size_hint()));
        while let Some(pair) = access.next_entry::<K, V>()? {
            pairs.push(pair);
        }
        build(pairs).ok_or_else(|| Error::custom("duplicate key"))
    }
}

impl<'de, K: Deserialize<'de> + Ord, V: Deserialize<'de>> Deserialize<'de> for SmallMap<K, V> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(MapVisitor(PhantomData))
    }
}
