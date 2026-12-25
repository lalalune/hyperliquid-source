#![forbid(unsafe_code)]
//! Minimal node #115 `base::l1_map::L1Map` lookup slice (`get`).

use std::collections::{BTreeMap, VecDeque};

/// Hybrid sorted map backed by `VecDeque<(K, V)>` when small and `BTreeMap<K, V>` when large.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

impl<K: Ord, V> L1Map<K, V> {
    pub fn get(&self, key: &K) -> Option<&V> {
        match self {
            Self::Small(ring) => {
                let idx = ring.binary_search_by(|(k, _)| k.cmp(key)).ok()?;
                ring.get(idx).map(|(_, v)| v)
            }
            Self::Large(tree) => tree.get(key),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn small_and_large_get_agree_on_hits_and_misses() {
        let mut ring = VecDeque::new();
        let mut tree = BTreeMap::new();
        for i in 0u8..16 {
            let k = [i; 20];
            ring.push_back((k, i as i64 * 10));
            tree.insert(k, i as i64 * 10);
        }
        let small = L1Map::Small(ring);
        let large = L1Map::Large(tree);
        for i in 0u8..20 {
            let k = [i; 20];
            assert_eq!(small.get(&k), large.get(&k));
            if i < 16 {
                assert_eq!(small.get(&k), Some(&(i as i64 * 10)));
            } else {
                assert_eq!(small.get(&k), None);
            }
        }
    }

    #[test]
    fn small_ring_get_handles_wrapped_buffer() {
        let mut ring = VecDeque::with_capacity(8);
        for i in 0u8..5 {
            ring.push_back(([i; 20], i as u64));
        }
        ring.pop_front();
        ring.pop_front();
        for i in 5u8..9 {
            ring.push_back(([i; 20], i as u64));
        }
        let map = L1Map::Small(ring);
        assert_eq!(map.get(&[1; 20]), None);
        for i in 2u8..9 {
            assert_eq!(map.get(&[i; 20]), Some(&(i as u64)));
        }
    }
}
