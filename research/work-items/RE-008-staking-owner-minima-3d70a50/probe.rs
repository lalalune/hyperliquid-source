#[cfg(not(test))]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[allow(dead_code)]
mod base;
use base::L1Map;
type Key = [u8; 20];
type Stake = (u64, u64);

#[unsafe(no_mangle)]
pub fn project(stakes: &L1Map<Key, Stake>) -> Vec<(Key, u64)> {
    stakes
        .iter()
        .map(|(owner, stake)| (*owner, stake.0))
        .collect()
}

use std::collections::btree_map;
#[unsafe(no_mangle)]
pub fn tree_step<'a>() -> fn(&mut btree_map::Iter<'a, Key, Stake>) -> Option<(&'a Key, &'a Stake)> {
    btree_map::Iter::next
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, VecDeque};

    fn row(i: u8) -> (Key, Stake) {
        let mut key = [0; 20];
        key[19] = i;
        (
            key,
            (if i == 1 { 0 } else { u64::MAX - i as u64 }, u64::MAX),
        )
    }

    #[test]
    fn wrapped_and_tree() {
        assert_eq!(size_of::<(Key, Stake)>(), 40);
        assert_eq!(size_of::<(Key, u64)>(), 32);
        let mut ring = VecDeque::with_capacity(8);
        ring.extend((0..8).map(row));
        ring.pop_front();
        ring.push_back(row(8));
        assert!(!ring.as_slices().1.is_empty());
        let sorted = (1..9).map(row).collect::<BTreeMap<_, _>>();
        let out = project(&L1Map::Small(ring));
        assert_eq!(project(&L1Map::Large(sorted)), out);
        assert_eq!(out.len(), 8);
        assert_eq!(out[0], (row(1).0, 0));
        assert_eq!(out[7], (row(8).0, u64::MAX - 8));
    }

    #[test]
    fn sizes_and_order() {
        for n in [0, 1, 3, 4, 5, 64, 65, 99] {
            let tree = (0..n).rev().map(row).collect::<BTreeMap<_, _>>();
            let projected = project(&L1Map::Large(tree));
            assert_eq!(projected.len(), n as usize);
            for (i, (key, value)) in projected.iter().enumerate() {
                assert_eq!(key[19], i as u8);
                assert_eq!(*value, if i == 1 { 0 } else { u64::MAX - i as u64 });
            }
        }
        assert!(project(&L1Map::default()).is_empty());
    }
}
