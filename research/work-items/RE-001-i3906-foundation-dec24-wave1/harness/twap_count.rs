//! 0x2d35520 and 0x2d357d0: number of TWAPs one user holds in the two tracker maps. MIT.
//! Same source as RE-006-i3915-twap-user-count, with the hybrid map reduced to what the function uses.
pub mod l1_map {
    use std::collections::{BTreeMap, VecDeque};
    pub enum L1Map<K, V> { Small(VecDeque<(K, V)>), Large(BTreeMap<K, V>) }
    impl<K: Ord, V> L1Map<K, V> {
        pub fn get(&self, key: &K) -> Option<&V> {
            match self {
                L1Map::Small(rows) => rows.binary_search_by(|(k, _)| k.cmp(key)).ok()
                    .and_then(|i| rows.get(i).map(|(_, v)| v)),
                L1Map::Large(tree) => tree.get(key),
            }
        }
        pub fn len(&self) -> usize {
            match self { L1Map::Small(rows) => rows.len(), L1Map::Large(tree) => tree.len() }
        }
    }
}
pub mod tracker {
    use super::l1_map::L1Map;
    type User = [u8; 20];
    #[repr(C)]
    pub struct Tracker(pub [u64; 3], pub L1Map<User, L1Map<u64, [u64; 13]>>, pub L1Map<User, L1Map<u64, [u64; 11]>>);
    #[inline(never)]
    pub fn pending(tracker: &Tracker, user: &User) -> usize {
        let a = tracker.1.get(user).map(|m| m.len()).unwrap_or_default();
        let b = tracker.2.get(user).map(|m| m.len()).unwrap_or_default();
        let (sum, overflow) = a.overflowing_add(b);
        if overflow { a.saturating_add(b) } else { sum }
    }
}
#[inline(never)]
pub fn keep() -> usize { tracker::pending as usize }
