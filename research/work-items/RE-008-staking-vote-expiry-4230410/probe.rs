//! RE-008 #3928. Iterator and Time layout adapted from RE-001-i3928-core-logic-wave3 (MIT).
#![allow(dead_code)]
#[cfg(not(test))]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use std::collections::{BTreeMap, VecDeque, btree_map, vec_deque};

#[repr(C)]
#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Time {
    pub date: i32,
    pub secs: u32,
    pub frac: u32,
}

use inner::*;
mod inner {
    use super::*;
    pub enum L1Map<K, V> {
        Small(VecDeque<(K, V)>),
        Large(BTreeMap<K, V>),
    }

    pub enum L1MapIter<'a, K, V> {
        Small(vec_deque::Iter<'a, (K, V)>),
        Large(btree_map::Iter<'a, K, V>),
    }

    impl<'a, K, V> Iterator for L1MapIter<'a, K, V> {
        type Item = (&'a K, &'a V);
        #[inline]
        fn next(&mut self) -> Option<Self::Item> {
            match self {
                Self::Small(it) => it.next().map(|(k, v)| (k, v)),
                Self::Large(it) => step(it),
            }
        }
    }

    #[inline(never)]
    fn step<'a, K, V>(it: &mut btree_map::Iter<'a, K, V>) -> Option<(&'a K, &'a V)> {
        it.next()
    }
    impl<K, V> L1Map<K, V> {
        #[inline]
        pub fn iter(&self) -> L1MapIter<'_, K, V> {
            match self {
                Self::Small(d) => L1MapIter::Small(d.iter()),
                Self::Large(m) => L1MapIter::Large(m.iter()),
            }
        }
    }
    impl<K, V> L1Map<K, V> {
        pub fn values(&self) -> impl Iterator<Item = &V> {
            self.iter().map(|x| x.1)
        }
    }
    impl<K: Ord, V> L1Map<K, V> {
        pub fn get(&self, k: &K) -> Option<&V> {
            match self {
                Self::Small(r) => r
                    .binary_search_by(|(a, _)| a.cmp(k))
                    .ok()
                    .and_then(|i| r.get(i).map(|x| &x.1)),
                Self::Large(m) => m.get(k),
            }
        }
    }
}
type Key = [u8; 20];
pub struct Votes(L1Map<Key, Time>, L1Map<(), Time>);
#[repr(C)]
pub struct Tracker(L1Map<(), Votes>, u64);
#[unsafe(no_mangle)]
pub fn expired(rows: L1MapIter<'_, Key, Tracker>, now: Time) -> Vec<Key> {
    rows.map(|(k, v)| (*k, v))
        .filter_map(|(k, v)| {
            if let Some(votes) = v.0.get(&()) {
                if !votes.0.values().chain(votes.1.values()).all(|t| *t <= now) {
                    return None;
                }
            }
            Some(k)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    fn map<K: Ord, V>(rows: Vec<(K, V)>, tree: bool) -> L1Map<K, V> {
        if tree {
            L1Map::Large(rows.into_iter().collect())
        } else {
            L1Map::Small(rows.into())
        }
    }
    fn time(date: i32, secs: u32, frac: u32) -> Time {
        Time { date, secs, frac }
    }
    fn tracker(signer: Option<Time>, unit: Option<Time>, tree: bool) -> Tracker {
        let a = map(signer.map(|t| ([1; 20], t)).into_iter().collect(), tree);
        let b = map(unit.map(|t| ((), t)).into_iter().collect(), tree);
        Tracker(map(vec![((), Votes(a, b))], tree), 0)
    }
    #[test]
    fn expiry_edges() {
        let now = time(-1, 2, 3);
        for tree in [false, true] {
            for (stamp, older) in [
                (time(i32::MIN, u32::MAX, u32::MAX), true),
                (time(0, 0, 0), false),
                (time(-1, 1, u32::MAX), true),
                (time(-1, 3, 0), false),
                (time(-1, 2, 2), true),
                (now, true),
                (time(-1, 2, 4), false),
            ] {
                for (a, b) in [(Some(stamp), Some(now)), (Some(now), Some(stamp))] {
                    let rows = map(vec![([7; 20], tracker(a, b, tree))], tree);
                    let result = expired(rows.iter(), now);
                    assert_eq!(result, if older { vec![[7; 20]] } else { vec![] });
                }
            }
        }
    }
    #[test]
    fn order_missing_and_mixed() {
        assert_eq!(size_of::<(Key, Tracker)>(), 64);
        assert_eq!(size_of::<Votes>(), 64);
        assert_eq!(size_of::<Time>(), 12);
        assert_eq!(size_of::<L1MapIter<'_, Key, Tracker>>(), 72);
        for tree in [false, true] {
            let now = time(0, 0, 0);
            let mut rows = Vec::new();
            rows.push(([0; 20], tracker(None, Some(time(0, 0, 1)), tree)));
            rows.push(([1; 20], Tracker(map(vec![], tree), 0)));
            rows.push(([2; 20], tracker(None, None, tree)));
            let mixed = Votes(
                map(vec![([0; 20], now), ([1; 20], time(1, 0, 0))], tree),
                map(vec![], tree),
            );
            rows.push(([3; 20], Tracker(map(vec![((), mixed)], tree), 0)));
            for i in 4..=40 {
                rows.push(([i; 20], tracker(Some(now), None, tree)));
            }
            let rows = map(rows, tree);
            assert_eq!(
                expired(rows.iter(), now),
                (1..=40)
                    .filter(|i| *i != 3)
                    .map(|i| [i; 20])
                    .collect::<Vec<_>>()
            );
        }
    }
}
