// SPDX-License-Identifier: MIT
#![allow(dead_code)]
#[cfg(not(test))]
mod jem;
mod l1_map;
use l1_map::{Entry, L1Map};

#[cfg(not(control))]
type Key = (i32, u32, u32);
#[cfg(control)]
type Key = (u32, u32, u32);
type Value = Vec<[u64; 4]>;

#[unsafe(no_mangle)]
pub fn lookup(m: &mut L1Map<Key, Value>, key: Key) -> Entry<'_, Key, Value> {
    m.entry(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lexicographic_boundaries() {
        let keys = [
            (i32::MIN, u32::MAX, u32::MAX),
            (-1, 0, 0),
            (0, 0, 0),
            (0, 0, u32::MAX),
            (0, u32::MAX, 0),
            (i32::MAX, 0, 0),
        ];
        let mut m = L1Map::new();
        for (i, &k) in keys.iter().enumerate().rev() {
            lookup(&mut m, k).or_default().push([i as u64; 4]);
        }
        assert!(m.iter().map(|(k, _)| *k).eq(keys));
        for (i, &k) in keys.iter().enumerate() {
            assert_eq!(*lookup(&mut m, k).or_default(), vec![[i as u64; 4]]);
        }
    }

    #[test]
    fn misses_and_transitions() {
        assert_eq!(size_of::<(Key, Value)>(), 40);
        let mut m = L1Map::new();
        for k in 0..64 {
            lookup(&mut m, (k, 1, 0)).or_default().push([k as u64; 4]);
        }
        assert!(matches!(lookup(&mut m, (63, 1, 0)), Entry::Occupied(_)));
        assert!(!m.is_large());
        lookup(&mut m, (-1, 1, 0)).or_default();
        assert!(m.is_large());
        assert_eq!(*lookup(&mut m, (63, 1, 0)).or_default(), vec![[63; 4]]);
        for n in [0, 1, 31, 32] {
            let mut tree = L1Map::Large(
                (0..n).map(|i| ((i, 1, 0), vec![[i as u64; 4]])).collect(),
            );
            assert!(matches!(lookup(&mut tree, (0, 0, 0)), Entry::Vacant(_)));
            assert_eq!(tree.is_large(), n == 32);
            assert_eq!(tree.len(), n as usize);
        }
    }
}
