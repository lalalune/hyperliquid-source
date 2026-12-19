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
type Reader<'a> = serde_json::Deserializer<serde_json::de::StrRead<'a>>;
fn read<'a, K: Deserialize<'a> + Ord, V: Deserialize<'a>>(
    d: &mut Reader<'a>,
) -> Result<L1Map<K, V>, serde_json::Error> {
    d.deserialize_any(Rows(PhantomData))
}

#[inline(never)]
fn second<'a, K: Deserialize<'a> + Ord, V: Deserialize<'a>>(
    d: &mut Reader<'a>,
) -> Result<L1Map<K, V>, serde_json::Error> {
    d.deserialize_struct("", &[], Rows(PhantomData))
}
use family_b::{L1Map, Address, Validator, UniqueKeyState, NoVoter, Hash32, Signature};

#[derive(serde::Deserialize, PartialOrd, Ord, PartialEq, Eq)]
pub struct UserAndNonce {
    #[serde(alias = "user")]
    pub u: Address,
    #[serde(alias = "nonce")]
    pub n: u64,
}

#[derive(serde::Deserialize, PartialOrd, Ord, PartialEq, Eq)]
pub struct DestinationAndUsd {
    pub destination: Address,
    pub usd: u64,
}

type Signed<V> = UniqueKeyState<V, Validator, NoVoter, Signature>;
fn main() {
    #[cfg(not(control))]
    black_box(read::<(), Event> as *const ());
    black_box(read::<UserAndNonce, Signed<DestinationAndUsd>> as *const ());
    black_box(second::<UserAndNonce, Signed<DestinationAndUsd>> as *const ());
    black_box(read::<UserAndNonce, Signed<Hash32>> as *const ());
    black_box(second::<UserAndNonce, Signed<Hash32>> as *const ());
}
#[derive(serde::Deserialize)]
#[allow(dead_code)]
struct Event {
    code: u32,
    #[serde(skip)]
    cause: Option<std::io::Error>,
}
