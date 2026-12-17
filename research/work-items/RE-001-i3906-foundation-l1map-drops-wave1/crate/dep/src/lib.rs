#![forbid(unsafe_code)]

use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;

/// Clean-room reconstruction of Hyperliquid node #115's hybrid `L1Map<K, V>`
/// (`Small(VecDeque<(K, V)>) | Large(BTreeMap<K, V>)`) for verifying
/// `drop_in_place` codegen across uncovered `foundation` (`base/src/l1_map.rs`)
/// instantiations.
pub const SMALL_CAPACITY_THRESHOLD: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

impl<K, V> Default for L1Map<K, V> {
    fn default() -> Self {
        Self::new()
    }
}

impl<K, V> L1Map<K, V> {
    #[inline]
    pub const fn new() -> Self {
        Self::Small(VecDeque::new())
    }

    #[inline]
    pub fn len(&self) -> usize {
        match self {
            Self::Small(v) => v.len(),
            Self::Large(m) => m.len(),
        }
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    #[inline]
    pub fn is_large(&self) -> bool {
        matches!(self, Self::Large(_))
    }
}

impl<K: Ord, V> L1Map<K, V> {
    pub fn insert(&mut self, key: K, value: V) -> Option<V> {
        match self {
            Self::Small(ring) => match ring.binary_search_by(|(k, _)| k.cmp(&key)) {
                Ok(idx) => Some(std::mem::replace(&mut ring[idx].1, value)),
                Err(idx) => {
                    if ring.len() < SMALL_CAPACITY_THRESHOLD {
                        ring.insert(idx, (key, value));
                    } else {
                        let mut map: BTreeMap<K, V> = std::mem::take(ring).into_iter().collect();
                        map.insert(key, value);
                        *self = Self::Large(map);
                    }
                    None
                }
            },
            Self::Large(map) => map.insert(key, value),
        }
    }

    pub fn get(&self, key: &K) -> Option<&V> {
        match self {
            Self::Small(ring) => ring
                .binary_search_by(|(k, _)| k.cmp(key))
                .ok()
                .map(|idx| &ring[idx].1),
            Self::Large(map) => map.get(key),
        }
    }
}

pub trait Erased {}
impl<T> Erased for T {}

#[inline(never)]
fn erase<T: 'static>(v: T) -> Box<dyn Erased> {
    Box::new(v)
}

pub fn build_drop_vtables() -> Vec<Box<dyn Erased>> {
    vec![
        // --- Group A: Outlined BTreeMap::drop (2+ drop sites per (K, V)) ---
        // Stride 16 (align 4): 39 B (78 FDEs), Option 57 B (2 FDEs)
        erase((L1Map::<[u32; 4], ()>::new(), 0u64)),
        erase(Option::<L1Map<[u32; 4], ()>>::None),
        // Stride 48 (align 8): 43 B (67 FDEs), ([u8; 20], L1Map) 44 B (10 FDEs)
        erase((L1Map::<[u64; 6], ()>::new(), 0u64)),
        erase(([0u8; 20], L1Map::<[u64; 6], ()>::new())),
        // Stride 24 (align 4): 43 B (51 FDEs), Option 61 B (3 FDEs)
        erase((L1Map::<[u32; 6], ()>::new(), 0u64)),
        erase(Option::<L1Map<[u32; 6], ()>>::None),
        // Stride 56 (align 8): 39 B (43 FDEs)
        erase((L1Map::<[u64; 7], ()>::new(), 0u64)),
        erase(Option::<L1Map<[u64; 7], ()>>::None),
        // Stride 32 (align 4): 39 B (34 FDEs), (u32, L1Map) 40 B (1 FDE)
        erase((L1Map::<[u32; 8], ()>::new(), 0u64)),
        erase((0u32, L1Map::<[u32; 8], ()>::new())),
        // Stride 72 (align 8): 43 B (32 FDEs)
        erase((L1Map::<[u64; 9], ()>::new(), 0u64)),
        erase(Option::<L1Map<[u64; 9], ()>>::None),
        // Outlined non-Copy drop loop: 102 B (23 FDEs)
        erase(L1Map::<[u64; 5], (VecDeque<u64>, VecDeque<u64>)>::new()),
        erase(Option::<L1Map<[u64; 5], (VecDeque<u64>, VecDeque<u64>)>>::None),
        // Stride 20 (align 4): 43 B (23 FDEs)
        erase((L1Map::<[u32; 5], ()>::new(), 0u64)),
        erase(Option::<L1Map<[u32; 5], ()>>::None),
        // Stride 96 (align 4): 43 B (20 FDEs), ([u8; 20], L1Map) 44 B (10 FDEs)
        erase((L1Map::<[u32; 24], ()>::new(), 0u64)),
        erase(([0u8; 20], L1Map::<[u32; 24], ()>::new())),
        // Stride 33 (align 1): 45 B (13 FDEs)
        erase((L1Map::<[u8; 33], ()>::new(), 0u64)),
        erase(Option::<L1Map<[u8; 33], ()>>::None),
        // Stride 12 (align 2): 43 B (10 FDEs)
        erase((L1Map::<[u16; 6], ()>::new(), 0u64)),
        erase(Option::<L1Map<[u16; 6], ()>>::None),
        // Stride 112 (align 4): 39 B (5 FDEs), ([u8; 20], L1Map) 40 B (10 FDEs)
        erase((L1Map::<[u32; 28], ()>::new(), 0u64)),
        erase(([0u8; 20], L1Map::<[u32; 28], ()>::new())),
        // Stride 41 (align 1): 43 B (7 FDEs)
        erase((L1Map::<[u8; 41], ()>::new(), 0u64)),
        erase(Option::<L1Map<[u8; 41], ()>>::None),
        // Stride 80 (align 4): 43 B (7 FDEs)
        erase((L1Map::<[u32; 20], ()>::new(), 0u64)),
        erase(Option::<L1Map<[u32; 20], ()>>::None),
        // Stride 64 (align 8): 39 B (5 FDEs)
        erase((L1Map::<[u64; 8], ()>::new(), 0u64)),
        erase(Option::<L1Map<[u64; 8], ()>>::None),
        // Stride 40 (align 8): Option 61 B (3 FDEs), ([u8; 20], L1Map) 44 B (1 FDE)
        erase(Option::<L1Map<[u64; 5], ()>>::None),
        erase(([0u8; 20], L1Map::<[u64; 5], ()>::new())),
        // Stride 128 (align 4): 39 B (2 FDEs)
        erase((L1Map::<[u32; 32], ()>::new(), 0u64)),
        erase(Option::<L1Map<[u32; 32], ()>>::None),
        // Outlined Option<L1Map<String, String>>: 125 B (4 FDEs)
        erase(L1Map::<String, String>::new()),
        erase(Option::<L1Map<String, String>>::None),

        // --- Group B: Inlined BTreeMap::drop (single site per distinct (K, V)) ---
        // 504 B family (24 FDEs)
        erase(L1Map::<u64, Vec<u64>>::new()),
        erase(L1Map::<[u8; 20], Vec<u64>>::new()),
        erase(L1Map::<[u8; 20], Vec<[u64; 2]>>::new()),
        erase(L1Map::<u8, Vec<[u64; 2]>>::new()),
        erase(L1Map::<u64, Vec<[u64; 2]>>::new()),
        erase(L1Map::<u8, Vec<u64>>::new()),
        // 500 B family (8 FDEs)
        erase(L1Map::<String, [u64; 2]>::new()),
        erase(L1Map::<u8, (u64, String)>::new()),
        erase(Option::<L1Map<String, u8>>::None),
        // 513 B family (4 FDEs)
        erase(L1Map::<String, [u64; 4]>::new()),
    ]
}

#[inline(never)]
pub fn run_all() {
    black_box(build_drop_vtables());
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::size_of;

    #[test]
    fn niche_layout_matches_node115_representation() {
        assert_eq!(size_of::<L1Map<u64, u64>>(), 32);
        assert_eq!(size_of::<Option<L1Map<u64, u64>>>(), 32);
        assert_eq!(size_of::<L1Map<[u8; 20], Vec<u64>>>(), 32);
        assert_eq!(size_of::<Option<L1Map<String, String>>>(), 32);
    }

    #[test]
    fn small_to_large_upgrade_and_drop_semantics() {
        let mut m: L1Map<u64, Vec<u64>> = L1Map::new();
        assert!(!m.is_large());
        for i in 0..=SMALL_CAPACITY_THRESHOLD as u64 {
            assert_eq!(m.insert(i, vec![i, i + 1]), None);
        }
        assert!(m.is_large());
        assert_eq!(m.len(), SMALL_CAPACITY_THRESHOLD + 1);
        assert_eq!(m.get(&0), Some(&vec![0, 1]));
        assert_eq!(m.get(&64), Some(&vec![64, 65]));
        assert_eq!(m.insert(10, vec![99]), Some(vec![10, 11]));
        assert_eq!(m.get(&10), Some(&vec![99]));
        drop(m);
    }

    #[test]
    fn vtables_construct_and_drop_cleanly() {
        let items = build_drop_vtables();
        assert_eq!(items.len(), 46);
        drop(items);
    }
}
