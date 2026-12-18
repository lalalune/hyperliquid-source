// SPDX-License-Identifier: MIT
#![forbid(unsafe_code)]
use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use std::hint::black_box;
use std::marker::PhantomData;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

struct KeySeed<K, V>(PhantomData<(K, V)>);
impl<'de, K: Deserialize<'de>, V> de::DeserializeSeed<'de> for KeySeed<K, V> {
    type Value = K;
    #[inline(always)]
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<K, D::Error> {
        K::deserialize(d)
    }
}
struct Rows<K, V>(PhantomData<(K, V)>);

impl<'de, K: Deserialize<'de> + Ord, V: Deserialize<'de>> Visitor<'de> for Rows<K, V> {
    type Value = L1Map<K, V>;
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a map")
    }
    #[inline(never)]
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let limit = (1 << 20) / std::mem::size_of::<(K, V)>();
        let mut entries = Vec::with_capacity(map.size_hint().unwrap_or_default().min(limit));
        while let Some(entry) = map.next_entry_seed(KeySeed::<K, V>(PhantomData), PhantomData)? {
            entries.push(entry);
        }
        L1Map::from_unique_rows(entries).ok_or_else(|| de::Error::custom("duplicate key"))
    }
    #[inline(never)]
    fn visit_seq<A: SeqAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let limit = (1 << 20) / std::mem::size_of::<(K, V)>();
        let mut entries = Vec::with_capacity(map.size_hint().unwrap_or_default().min(limit));
        while let Some(entry) = map.next_element()? {
            entries.push(entry);
        }
        L1Map::from_unique_rows(entries).ok_or_else(|| de::Error::custom("duplicate key"))
    }
}
type JsonReader<'a> = serde_json::Deserializer<serde_json::de::StrRead<'a>>;
fn json<'a, K: Deserialize<'a> + Ord, V: Deserialize<'a>>(
    d: &mut JsonReader<'a>,
) -> Result<L1Map<K, V>, serde_json::Error> {
    d.deserialize_any(Rows(PhantomData))
}

#[inline(never)]
fn second<'a, K: Deserialize<'a> + Ord, V: Deserialize<'a>>(
    d: &mut JsonReader<'a>,
) -> Result<L1Map<K, V>, serde_json::Error> {
    d.deserialize_struct("", &[], Rows(PhantomData))
}
use alt_state_decode::L1Map;
use alt_state_decode::User;
use row_reads::*;

use alt_state_decode::{CValidator, CValidatorState};
fn main() {
    black_box(json::<CValidator, CValidatorState> as *const ());
    black_box(second::<CValidator, CValidatorState> as *const ());
    black_box(json::<User, PublisherVisorVersionReport> as *const ());
    black_box(second::<User, PublisherVisorVersionReport> as *const ());
    black_box(json::<CValidator, PublisherVisorVersionReport> as *const ());
    black_box(second::<CValidator, PublisherVisorVersionReport> as *const ());
    black_box(json::<User, CValidatorState> as *const ());
    black_box(second::<User, CValidatorState> as *const ());
}
