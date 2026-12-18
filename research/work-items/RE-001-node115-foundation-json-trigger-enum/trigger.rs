// SPDX-License-Identifier: MIT
#![forbid(unsafe_code)]
use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use std::hint::black_box;
use std::marker::PhantomData;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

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
        while let Some(entry) = map.next_entry()? {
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
use alt_state_decode::{book::*, L1Map, Oid};
struct SizedMarket<M>(PhantomData<M>);
impl<M: Market> Market for SizedMarket<M> {
    type Asset = M::Asset;
    type Px = M::Px;
    type Sz = Option<M::Sz>;
}
type Reader<'a> = serde_json::Deserializer<serde_json::de::StrRead<'a>>;
fn read<'a, V: Deserialize<'a>>(d: &mut Reader<'a>) -> Result<L1Map<Oid, V>, serde_json::Error> {
    d.deserialize_any(Rows(PhantomData))
}
fn main() {
    black_box(read::<Event> as *const ());
    black_box(read::<UntriggeredOrder<SizedMarket<PerpMarket>>> as *const ());
    black_box(read::<UntriggeredOrder<SizedMarket<SpotMarket>>> as *const ());
}
#[derive(serde::Deserialize)]
#[allow(dead_code)]
struct Event {
    code: u32,
    #[serde(skip)]
    cause: Option<std::io::Error>,
}

#[derive(serde::Deserialize)]
#[serde(bound(deserialize = "M: Market"))]
#[allow(dead_code)]
enum UntriggeredOrder<M: Market> {
    #[cfg_attr(control, serde(rename = "t"))]
    #[cfg_attr(not(control), serde(rename = "s"))]
    Trigger(TriggerOrder<M>),
    #[cfg_attr(control, serde(rename = "s"))]
    #[cfg_attr(not(control), serde(rename = "t"))]
    TrailingStop(TrailingStopOrder<M>),
}
