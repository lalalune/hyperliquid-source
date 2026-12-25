//! The serde reader of `L1Map`.
use crate::map::L1Map;
use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use std::{fmt, marker::PhantomData};

impl<'de, K: Deserialize<'de> + Ord, V: Deserialize<'de>> Deserialize<'de> for L1Map<K, V> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Rows<K, V>(PhantomData<(K, V)>);
        impl<'de, K: Deserialize<'de> + Ord, V: Deserialize<'de>> Visitor<'de> for Rows<K, V> {
            type Value = L1Map<K, V>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a map")
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<L1Map<K, V>, A::Error> {
                let mut rows = crate::rows::with_hint::<(K, V)>(a.size_hint());
                while let Some(row) = a.next_element::<(K, V)>()? {
                    rows.push(row);
                }
                L1Map::from_unique_rows(rows).ok_or_else(|| de::Error::custom("duplicate key"))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<L1Map<K, V>, A::Error> {
                let mut rows = crate::rows::with_hint::<(K, V)>(a.size_hint());
                while let Some(row) = a.next_entry::<K, V>()? {
                    rows.push(row);
                }
                L1Map::from_unique_rows(rows).ok_or_else(|| de::Error::custom("duplicate key"))
            }
        }
        if d.is_human_readable() { d.deserialize_any(Rows(PhantomData)) } else { d.deserialize_seq(Rows(PhantomData)) }
    }
}
