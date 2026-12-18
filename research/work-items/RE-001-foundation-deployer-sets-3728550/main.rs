use alt_state_decode::{L1Map, User};
use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use std::collections::BTreeSet;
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

type Json<'a> = serde_json::Deserializer<serde_json::de::StrRead<'a>>;
fn json<'a, K: Deserialize<'a> + Ord, V: Deserialize<'a>>(
    d: &mut Json<'a>,
) -> Result<L1Map<K, V>, serde_json::Error> {
    d.deserialize_any(Rows(PhantomData))
}

#[inline(never)]
fn second<'a, K: Deserialize<'a> + Ord, V: Deserialize<'a>>(
    d: &mut Json<'a>,
) -> Result<L1Map<K, V>, serde_json::Error> {
    d.deserialize_struct("", &[], Rows(PhantomData))
}

use alt_state_decode::votes::OutcomeSubDeployerActionVariant;
use rows::Hip3DeployActionVariant;
fn main() {
    type Users = std::collections::btree_set::IntoIter<User>;
    black_box(Users::next as *const ());
    black_box(Users::next_back as *const ());
    macro_rules! use_map {
        ($k:ty,$v:ty) => {{
            black_box(json::<$k, $v> as *const ());
            black_box(second::<$k, $v> as *const ());
        }};
    }
    use_map!(OutcomeSubDeployerActionVariant, BTreeSet<User>);
    use_map!(Hip3DeployActionVariant, BTreeSet<User>);
}
