#![forbid(unsafe_code)]
//! Separate-crate `contains_key` lookup for `node115_base::l1_map::L1Map`,
//! mirroring node #115's separate `base` crate ThinLTO inlining boundary.

use node115_base::l1_map::L1Map;

pub fn contains_key<K: Ord, V>(map: &L1Map<K, V>, key: &K) -> bool {
    match map {
        L1Map::Small(deque) => deque.binary_search_by(|(k, _)| k.cmp(key)).is_ok(),
        L1Map::Large(tree) => tree.contains_key(key),
    }
}
