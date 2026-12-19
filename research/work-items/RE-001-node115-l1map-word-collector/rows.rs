// SPDX-License-Identifier: MIT
// Adapted from RE-001-node115-residual-star-collect/rows.rs.
use std::collections::{BTreeMap, VecDeque};
pub enum Hybrid<K, V> {
    Ring(VecDeque<(K, V)>),
    Tree(BTreeMap<K, V>),
}
impl<K: Ord, V> Hybrid<K, V> {
    fn from_sorted(entries: Vec<(K, V)>) -> Self {
        if entries.len() > 64 {
            Self::Tree(entries.into_iter().collect())
        } else {
            let mut ring = VecDeque::from(entries);
            ring.shrink_to_fit();
            Self::Ring(ring)
        }
    }
}
impl<K: Ord, V> Hybrid<K, V> {
    #[inline(never)]
    pub fn from_rows(mut entries: Vec<(K, V)>) -> Self {
        sort_rows(&mut entries);
        entries.dedup_by(|a, b| {
            if a.0 == b.0 {
                std::mem::swap(a, b);
                true
            } else {
                false
            }
        });
        Self::from_sorted(entries)
    }
}
#[inline(never)]
// Keep a second user of the same stable sort in the upstream crate.
#[cfg(shared)]
pub fn shared_sort(entries: Vec<(u64, u64)>) -> Hybrid<u64, u64> {
    let mut entries = entries;
    sort_rows(&mut entries);
    Hybrid::Ring(entries.into())
}
#[inline]
fn sort_rows<K: Ord, V>(entries: &mut [(K, V)]) {
    entries.sort_by(|a, b| a.0.cmp(&b.0));
}
impl<K: Ord + Copy, V: Copy> Hybrid<K, V> {
    #[inline(never)]
    pub fn copied(rows: &[(K, V)]) -> Self {
        Self::from_rows(rows.to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn last_value_and_unsigned_order() {
        let hi = 1_u64 << 63;
        let input = [(hi, 1), (0, 8), (hi, 2), (u64::MAX, 4), (hi, 3)];
        let Hybrid::Ring(r) = Hybrid::copied(&input) else {
            panic!()
        };
        assert_eq!(r, [(0, 8), (hi, 3), (u64::MAX, 4)]);
    }

    #[test]
    fn post_dedup_boundary() {
        for n in [0_u64, 1, 2, 20, 21, 63, 64, 65] {
            let mut input: Vec<_> = (0..n).rev().map(|k| (k, 0_u64)).collect();
            input.extend((0..n).map(|k| (k, k + 1)));
            let result = Hybrid::copied(&input);
            assert_eq!(matches!(result, Hybrid::Tree(_)), n > 64);
            let pairs: Vec<_> = match result {
                Hybrid::Ring(r) => r.into_iter().collect(),
                Hybrid::Tree(t) => t.into_iter().collect(),
            };
            assert!(pairs.into_iter().eq((0..n).map(|k| (k, k + 1))));
        }
    }
}
