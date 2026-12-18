//! RE-008 #3928, node #115. Only the first restore filter is compared.
use std::collections::{BTreeMap, BTreeSet, VecDeque};
type Key = [u8; 20];
#[repr(C)]
pub struct Retired {
    round: u64,
    owner: Key,
}
pub enum Map<V> {
    Ring(VecDeque<(Key, V)>),
    Tree(BTreeMap<Key, V>),
}
impl<V> Map<V> {
    #[inline]
    pub fn contains(&self, k: &Key) -> bool {
        match self {
            Self::Ring(r) => r.binary_search_by(|(a, _)| a.cmp(k)).is_ok(),
            Self::Tree(t) => t.contains_key(k),
        }
    }
}
#[unsafe(no_mangle)]
pub fn missing(jailed: &BTreeSet<Key>, active: &BTreeSet<Key>, retired: &Map<Retired>) -> Vec<Key> {
    jailed
        .iter()
        .copied()
        .filter(|k| !active.contains(k) && !retired.contains(k))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    fn key(i: u8) -> Key {
        let mut k = [0; 20];
        k[19] = i;
        k
    }
    fn entry(i: u8) -> (Key, Retired) {
        (
            key(i),
            Retired {
                round: 0,
                owner: key(7),
            },
        )
    }
    #[test]
    fn empty_and_independent_exclusions() {
        let all = BTreeSet::from([key(1), key(2), key(3), key(4)]);
        let empty = BTreeSet::new();
        let none = Map::Tree(BTreeMap::new());
        assert_eq!(missing(&empty, &all, &none), Vec::<Key>::new());
        assert_eq!(
            missing(&all, &empty, &none),
            Vec::from_iter(all.iter().copied())
        );
        let active = BTreeSet::from([key(1), key(2)]);
        let retired = Map::Tree(BTreeMap::from([entry(2), entry(3)]));
        assert_eq!(missing(&all, &active, &retired), [key(4)]);
        assert_eq!(missing(&all, &all, &retired), Vec::<Key>::new());
    }
    #[test]
    fn wrapped_ring_and_inner_nodes() {
        let mut ring = VecDeque::with_capacity(64);
        for _ in 0..47 {
            ring.push_back(entry(0));
        }
        ring.extend((0..16).map(|i| entry(i * 2)));
        ring.drain(..47);
        ring.extend((16..32).map(|i| entry(i * 2)));
        assert!(!ring.as_slices().1.is_empty());
        let tree = Map::Tree((0..32).map(|i| entry(i * 2)).collect());
        let active = (0..64).filter(|i| i % 3 == 0).map(key).collect();
        let mut first = key(2);
        first[0] = 1;
        let all = (0..64).map(key).chain([first]).collect();
        let expected: Vec<_> = (0..64)
            .filter(|i| i % 2 == 1 && i % 3 != 0)
            .map(key)
            .chain([first])
            .collect();
        for map in [Map::Ring(ring), tree] {
            assert_eq!(missing(&all, &active, &map), expected);
        }
    }
}
