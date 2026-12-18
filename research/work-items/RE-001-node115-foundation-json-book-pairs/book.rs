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
use alt_state_decode::{
    book::{PerpMarket, SpotMarket},
    L1Map, User,
};
use row_reads::{CurrentState, SizedMarket};
type Reader<'a> = serde_json::Deserializer<serde_json::de::StrRead<'a>>;
fn read<'a, V: Deserialize<'a>>(d: &mut Reader<'a>) -> Result<L1Map<User, V>, serde_json::Error> {
    d.deserialize_any(Rows(PhantomData))
}
fn main() {
    black_box(read::<CurrentState<SizedMarket<PerpMarket>>> as *const ());
    black_box(read::<CurrentState<SizedMarket<SpotMarket>>> as *const ());
    type Ballots = std::collections::btree_map::IntoIter<User, alt_state_decode::Vote>;
    black_box(Ballots::next as *const ());
    black_box(Ballots::next_back as *const ());
    black_box(std::ptr::drop_in_place::<alt_state_decode::Proposal> as unsafe fn(_));
    #[cfg(not(control))]
    black_box(read::<Event> as *const ());
    black_box(read::<alt_state_decode::agents::MultiSigSigners> as *const ());
    black_box(proposal as *const ());
}

#[derive(serde::Deserialize)]
#[allow(dead_code)]
struct Event {
    code: u32,
    #[serde(skip)]
    cause: Option<std::io::Error>,
}

#[derive(serde::Deserialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct L1TxHash(pub alt_state_decode::Hash32);

fn proposal<'a>(
    d: &mut Reader<'a>,
) -> Result<L1Map<L1TxHash, alt_state_decode::Proposal>, serde_json::Error> {
    d.deserialize_any(Rows(PhantomData))
}
