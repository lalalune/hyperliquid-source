#[path = "../../../src/node115-base/src/l1_map.rs"]
mod l1_map;
use l1_map::L1Map;
type Key = [u8; 20];
type Value = [u64; 4];
pub fn contains(map: &L1Map<Key, Value>, key: &Key) -> bool {
    match map {
        L1Map::Small(d) => d.binary_search_by(|(a, _)| a.cmp(key)).is_ok(),
        L1Map::Large(t) => t.contains_key(key),
    }
}
