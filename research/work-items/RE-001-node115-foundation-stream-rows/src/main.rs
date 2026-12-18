use alt_state_decode::{
    oracle_hip3::{MedianStreamTracker, ReferenceOracleKey},
    CValidator, L1Map, Px,
};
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
type Reader<'a> = rmp_serde::Deserializer<rmp_serde::decode::ReadRefReader<'a, [u8]>>;
fn read<'a, K: Deserialize<'a> + Ord, V: Deserialize<'a>>(
    d: &mut Reader<'a>,
) -> Result<L1Map<K, V>, rmp_serde::decode::Error> {
    d.deserialize_any(Rows(PhantomData))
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

fn main() {
    fn retain<K, V>() {
        type Rows<K, V> = std::collections::btree_map::IntoIter<K, V>;
        black_box(Rows::<K, V>::next as *const ());
        black_box(Rows::<K, V>::next_back as *const ());
    }
    use alt_state_decode::{small::LatestValue, User};
    use row_reads::Samples;
    black_box(read::<User, Samples> as *const ());
    black_box(std::ptr::drop_in_place::<Samples> as unsafe fn(_));
    retain::<CValidator, LatestValue<f64>>();

    black_box(read::<ReferenceOracleKey, MedianStreamTracker<Px>> as *const ());
    black_box(second::<ReferenceOracleKey, MedianStreamTracker<Px>> as *const ());
    black_box(json::<ReferenceOracleKey, MedianStreamTracker<Px>> as *const ());
    black_box(std::ptr::drop_in_place::<MedianStreamTracker<Px>> as unsafe fn(_));
    retain::<CValidator, LatestValue<Px>>();
}
