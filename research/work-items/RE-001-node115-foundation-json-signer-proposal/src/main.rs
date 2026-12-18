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
use alt_state_decode::L1Map;
fn main() {
    type Ballots = std::collections::btree_map::IntoIter<User, alt_state_decode::Vote>;
    black_box(Ballots::next as *const ());
    black_box(Ballots::next_back as *const ());
    use alt_state_decode::{agents::MultiSigSigners, Proposal, User};
    black_box(read::<User, MultiSigSigners> as *const ());
    black_box(read::<row_reads::L1TxHash, Proposal> as *const ());
    black_box(std::ptr::drop_in_place::<MultiSigSigners> as unsafe fn(_));
    black_box(std::ptr::drop_in_place::<Proposal> as unsafe fn(_));
    type Users = std::collections::btree_set::IntoIter<User>;
    black_box(Users::next as *const ());
    black_box(Users::next_back as *const ());
    black_box(second::<User, MultiSigSigners> as *const ());
    black_box(second::<row_reads::L1TxHash, Proposal> as *const ());
}
