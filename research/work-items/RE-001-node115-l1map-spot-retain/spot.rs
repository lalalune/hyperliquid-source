// MIT. Static #115 L1Map specialization. The concrete word types are layout models.
#![allow(dead_code)]
#[cfg(not(test))]
mod jem;
mod l1_map;
use l1_map::L1Map;
type Value = [u64; 3];
type Key = u64;

impl<K: Ord, V> L1Map<K, V> {
    // This threshold is for the measured 32-byte rows only.
    fn shrink(&mut self) {
        if let Self::Large(tree) = self && tree.len() < 32 {
            *self = Self::Small(std::mem::take(tree).into_iter().collect());
        }
    }

    #[inline(never)]
    fn retain(&mut self, mut keep: impl FnMut(&K, &mut V) -> bool) {
        match self {
            Self::Small(rows) => rows.retain_mut(|(key, v)| keep(key, v)),
            Self::Large(tree) => tree.retain(keep),
        }
        self.shrink();
    }
}

#[unsafe(no_mangle)]
pub fn prune(map: &mut L1Map<Key, Value>) {
    map.retain(|_, v| v[0] != 0 || v[if cfg!(tail) { 2 } else { 1 }] != 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wrapped() {
        let mut rows = std::collections::VecDeque::with_capacity(6);
        for i in 0..6 {
            rows.push_back((i, [0, 0, 9]));
        }
        for _ in 0..4 {
            rows.pop_front();
        }
        rows[1].1 = [0, 1 << 63, 0];
        rows.extend([(6, [0, 0, 1]), (7, [1, 0, 0]), (8, [0; 3]), (9, [2; 3])]);
        assert!(!rows.as_slices().1.is_empty());
        let mut m = L1Map::Small(rows);
        prune(&mut m);
        let L1Map::Small(rows) = m else { panic!() };
        assert_eq!(rows, [(5, [0, 1 << 63, 0]), (7, [1, 0, 0]), (9, [2; 3])]);
    }

    #[test]
    fn remaining_length() {
        for n in [0, 1, 31, 32, 33] {
            let mut m = L1Map::Large((0..64).map(|i| (i, [0, u64::from(i < n), 1])).collect());
            prune(&mut m);
            assert_eq!(m.len(), n as usize);
            assert_eq!(m.is_large(), n >= 32);
            for i in 0..64 {
                assert_eq!(m.get(&i).copied(), (i < n).then_some([0, 1, 1]));
            }
            prune(&mut m);
            assert_eq!(m.len(), n as usize);
        }
    }
}
