use alt_state_decode::{trackers, CValidator, CValidatorState, User};
use maps::L1Map;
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
        L1Map::read_rows(map.size_hint(), || map.next_entry(), de::Error::custom)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        L1Map::read_rows(map.size_hint(), || map.next_element(), de::Error::custom)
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

#[test]
fn read_messagepack_maps_and_pair_sequences() {
    fn decode(buf: &[u8]) -> Result<L1Map<u32, u64>, rmp_serde::decode::Error> {
        read(&mut rmp_serde::Deserializer::from_read_ref(buf))
    }

    for bytes in [&[0x82, 3, 7, 1, 2][..], &[0x92, 0x92, 3, 7, 0x92, 1, 2]] {
        let map = decode(bytes).unwrap();
        assert_eq!(map.len(), 2);
        assert_eq!(map.get(&1), Some(&2));
        assert_eq!(map.get(&3), Some(&7));
    }
    for bytes in [&[0x82, 3, 7, 3, 2][..], &[0x92, 0x92, 3, 7, 0x92, 3, 2]] {
        assert_eq!(decode(bytes).unwrap_err().to_string(), "duplicate key");
    }
    // A missing value must propagate even after a repeated key.
    for bytes in [
        &[0x83, 3, 7, 3, 2, 1][..],
        &[0x91, 0x92, 3],
        &[0x81, 3, 0xc1],
    ] {
        assert_ne!(decode(bytes).unwrap_err().to_string(), "duplicate key");
    }
}
