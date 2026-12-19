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
use std::collections::BTreeSet;
#[derive(serde::Deserialize, Ord, PartialOrd, Eq, PartialEq)]
enum AbstractionKind {
    Perp(Perp),
    Spot(Spot),
    Token(Token),
    Pdi(Pdi),
    ActivateDexAbstraction,
    ActivateUnifiedAccount,
    AllBoleTokens,
}
type Set = BTreeSet<AbstractionKind>;

use alt_state_decode::CValidator;
fn main() {
    black_box(json::<(), Event> as *const ());
    black_box(json::<CValidator, Set> as *const ());
    black_box(second::<CValidator, Set> as *const ());
    black_box(json::<User, Set> as *const ());
    black_box(second::<User, Set> as *const ());
}
#[derive(serde::Deserialize)]
#[allow(dead_code)]
struct Event {
    code: u32,
    #[serde(skip)]
    cause: Option<std::io::Error>,
}
#[derive(serde::Deserialize, Ord, PartialOrd, Eq, PartialEq)]
struct Perp(u64);
#[derive(serde::Deserialize, Ord, PartialOrd, Eq, PartialEq)]
struct Spot(u64);
#[derive(serde::Deserialize, Ord, PartialOrd, Eq, PartialEq)]
struct Token(u64);
#[derive(serde::Deserialize, Ord, PartialOrd, Eq, PartialEq)]
struct Pdi(#[cfg(not(control))] u64, #[cfg(control)] i64);
