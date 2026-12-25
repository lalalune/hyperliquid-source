use serde::de::{Deserialize, Deserializer, Error, MapAccess, Visitor};
use state_map_b::L1Map;
use std::{fmt, marker::PhantomData};

pub struct Rows<K, V>(pub L1Map<K, V>);
struct Reader<K, V>(PhantomData<(K, V)>);

impl<'de, K: Deserialize<'de> + Ord, V: Deserialize<'de>> Deserialize<'de> for Rows<K, V> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_map(Reader(PhantomData)).map(Rows)
    }
}

impl<'de, K: Deserialize<'de> + Ord, V: Deserialize<'de>> Visitor<'de> for Reader<K, V> {
    type Value = L1Map<K, V>;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a map")
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let memory = crate::buffer::hinted::<(K, V)>(map.size_hint());
        let capacity = memory.len();
        // SAFETY: the allocation has room for `capacity` rows of this type, and none is initialized yet.
        let mut rows = unsafe { Vec::from_raw_parts(Box::into_raw(memory).cast::<(K, V)>(), 0, capacity) };
        while let Some(row) = map.next_entry()? {
            rows.push(row);
        }
        L1Map::from_unique_rows(rows).ok_or_else(|| A::Error::custom("duplicate key"))
    }
}
