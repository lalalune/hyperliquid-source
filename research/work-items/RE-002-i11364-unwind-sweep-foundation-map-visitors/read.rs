use alt_state_decode::{trackers, CValidator, CValidatorState, L1Map, User};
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

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut entries = alt_state_decode::prealloc::rows_with_hint::<(K, V)>(map.size_hint());
        // The optional row is staged through identity adapters in the
        // compiler probe. The direct control accepts exactly the same rows.
        #[cfg(not(direct))]
        loop {
            let next = map.next_entry::<K, V>()?.map(|row| Some(row)).flatten();
            let Some(entry) = next.map_or(None, Some) else {
                break;
            };
            entries.push(entry);
        }
        #[cfg(direct)]
        while let Some(entry) = map.next_entry::<K, V>()? {
            entries.push(entry);
        }
        L1Map::from_unique_rows(entries).ok_or_else(|| de::Error::custom("duplicate key"))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut entries = alt_state_decode::prealloc::rows_with_hint::<(K, V)>(map.size_hint());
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
    d.deserialize_seq(Rows(PhantomData))
}
use rowlib::{EvmUserState, PublisherVisorVersionReport};
fn main() {
    black_box(read::<User, trackers::VaultUserState> as *const ());
    black_box(read::<CValidator, CValidatorState> as *const ());
    black_box(read::<CValidator, PublisherVisorVersionReport> as *const ());
    black_box(read::<User, EvmUserState> as *const ());
}
