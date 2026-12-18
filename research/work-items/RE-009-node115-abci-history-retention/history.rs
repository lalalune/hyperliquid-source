// Probe for both 40-byte-row histories. Object-only allocator.
include!("../RE-009-node115-abci-history-promote/growth.rs");
#[allow(dead_code)]
#[path = "../../../src/node115-base/src/l1_map.rs"]
mod l1_map;
use l1_map::{Iter, L1Map};
use std::collections::BTreeMap;
type History = L1Map<u64, [u8; 32]>;

impl<'a, K, V> DoubleEndedIterator for Iter<'a, K, V> {
    #[inline(never)]
    fn next_back(&mut self) -> Option<Self::Item> {
        match self {
            Self::Small(ring) => ring.next_back().map(|(k, v)| (k, v)),
            Self::Large(tree) => tree.next_back(),
        }
    }
}

impl History {
    fn compact(&mut self) {
        if let Self::Large(tree) = self
            && tree.len() < 32
        {
            *self = Self::Small(std::mem::take(tree).into_iter().collect());
        }
    }

    #[inline(never)]
    fn split_off(&mut self, key: &u64) -> Self {
        let mut rest = match self {
            Self::Small(ring) => {
                let cut = ring.partition_point(|(k, _)| k < key);
                Self::Small(ring.split_off(cut))
            }
            Self::Large(tree) => Self::Large(tree.split_off(key)),
        };
        self.compact();
        rest.compact();
        rest
    }

    #[inline(never)]
    pub fn retain_latest(&mut self) {
        if self.len() > 50
            && let Some((&key, _)) = self.iter().nth_back(49)
        {
            *self = self.split_off(&key);
        }
    }

    #[inline(never)]
    pub fn advance(&mut self, mark: Option<u64>) {
        if let Some(h) = mark {
            *self = self.split_off(&h.saturating_add(1));
        }
    }
}

fn main() {
    use std::hint::black_box as b;
    b(History::retain_latest as fn(&mut _));
    b(<Iter<'static, u64, [u8; 32]> as DoubleEndedIterator>::next_back as fn(_) -> _);
    b(std::collections::btree_map::Iter::<u64, [u8; 32]>::next_back as fn(_) -> _);
    b(History::advance as fn(&mut _, _));
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    fn make(n: usize, tree: bool) -> History {
        let items = (0..n as u64).map(|i| (3 * i, [i as u8; 32]));
        if tree {
            return History::Large(items.collect());
        }
        let mut ring = VecDeque::with_capacity(n);
        ring.extend(items);
        // Rotate the storage across the allocation boundary, then restore sorted rows.
        ring.rotate_left(n / 2);
        for (i, v) in ring.iter_mut().enumerate() {
            *v = (3 * i as u64, [i as u8; 32]);
        }
        if n >= 50 {
            assert!(!ring.as_slices().1.is_empty());
        }
        History::Small(ring)
    }

    #[test]
    fn last_fifty_sparse_keys() {
        for n in [0, 1, 49, 50, 51, 64, 65, 129] {
            for tree in [false, true] {
                let mut map = make(n, tree);
                map.retain_latest();
                let expected = (n.saturating_sub(50)..n).map(|i| (3 * i as u64, [i as u8; 32]));
                assert!(map.iter().map(|(k, v)| (*k, *v)).eq(expected));
            }
        }
    }

    #[test]
    fn markers_and_demotion() {
        for tree in [false, true] {
            for (mark, rows) in [
                (None, 64),
                (Some(0), 63),
                (Some(95), 32),
                (Some(96), 31),
                (Some(189), 0),
            ] {
                let mut map = make(64, tree);
                map.advance(mark);
                assert_eq!(map.len(), rows);
                assert_eq!(matches!(map, History::Large(_)), tree && rows >= 32);
                assert!(
                    map.iter()
                        .map(|(k, _)| *k)
                        .eq(((64 - rows)..64).map(|i| 3 * i as u64))
                );
            }
            let data = [(0, [0; 32]), (u64::MAX - 1, [1; 32]), (u64::MAX, [2; 32])];
            let mut map = if tree {
                History::Large(data.into())
            } else {
                History::Small(data.into())
            };
            map.advance(Some(u64::MAX));
            assert!(map.iter().eq([(&u64::MAX, &[2; 32])]));
        }
    }
}
