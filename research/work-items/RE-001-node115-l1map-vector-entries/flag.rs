// SPDX-License-Identifier: MIT
#![allow(dead_code)]
#[cfg(not(test))]
mod jem;
mod l1_map;
use l1_map::{Entry, L1Map};

#[cfg(not(control))]
type Key = (u64, bool);
#[cfg(control)]
type Key = (i64, bool);
type Value = Vec<[u64; 5]>;

#[unsafe(no_mangle)]
pub fn lookup(m: &mut L1Map<Key, Value>, key: Key) -> Entry<'_, Key, Value> {
    m.entry(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_flag_values() {
        let keys = [(0, false), (0, true), (1 << 63, false), (u64::MAX, true)];
        let mut m = L1Map::new();
        for (i, &k) in keys.iter().enumerate().rev() {
            lookup(&mut m, k).or_default().push([i as u64; 5]);
        }
        assert!(m.iter().map(|(k, _)| *k).eq(keys));
        for (i, &k) in keys.iter().enumerate() {
            assert_eq!(*lookup(&mut m, k).or_default(), vec![[i as u64; 5]]);
        }
    }

    #[test]
    fn representation_changes() {
        assert_eq!(size_of::<(Key, Value)>(), 40);
        let mut m = L1Map::new();
        for k in 0..64 {
            lookup(&mut m, (k, false)).or_default().push([k; 5]);
        }
        assert!(matches!(lookup(&mut m, (63, false)), Entry::Occupied(_)));
        assert!(!m.is_large());
        lookup(&mut m, (63, true)).or_default();
        assert!(m.is_large());
        assert_eq!(*lookup(&mut m, (63, false)).or_default(), vec![[63; 5]]);
        for n in [0, 1, 31, 32] {
            let mut tree = L1Map::Large(
                (0..n).map(|k| ((k, false), vec![[k; 5]])).collect(),
            );
            assert!(matches!(lookup(&mut tree, (0, true)), Entry::Vacant(_)));
            assert_eq!(tree.is_large(), n == 32);
            assert_eq!(tree.len(), n as usize);
        }
    }
}
