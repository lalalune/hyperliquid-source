//! #115 pending count. MIT. Iterator and time layout from RE-008-staking-vote-expiry-4230410.
//! Status and checked accumulation follow RE-011-i3917-bridge-signature-trackers.
#![allow(dead_code)]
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
        #[inline(always)]
        fn fold<B, F: FnMut(B, Self::Item) -> B>(mut self, mut result: B, mut f: F) -> B {
            while let Some(pair) = self.next() {
                result = f(result, pair)
            }
            result
        }
        #[inline]
        fn size_hint(&self) -> (usize, Option<usize>) {
            match self {
                Self::Small(i) => i.size_hint(),
                Self::Large(i) => i.size_hint(),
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
    impl<K: Ord, V> L1Map<K, V> {
        pub fn has(&self, k: &K) -> bool {
            match self {
                Self::Small(r) => r.binary_search_by(|(a, _)| a.cmp(k)).is_ok(),
                Self::Large(m) => m.contains_key(k),
            }
        }
    }
}
#[cfg(not(profile))]
type Key = [u8; 20];
#[cfg(profile)]
type Key = [u8; 32];
#[cfg(not(profile))]
type Outer = Key;
#[cfg(profile)]
type Outer = u64;
#[cfg(not(profile))]
type Value = Time;
#[cfg(profile)]
type Value = ();
pub struct Votes(L1Map<Key, Value>, L1Map<(), Time>);
#[repr(C)]
pub struct Tracker(L1Map<(), Votes>, Status<()>);
#[inline(never)]
#[track_caller]
fn total(it: impl Iterator<Item = usize>) -> usize {
    let mut sum = 0usize;
    for n in it {
        sum = add(sum, n)
    }
    sum
}
#[unsafe(no_mangle)]
pub fn count(rows: L1MapIter<'_, Outer, Tracker>, key: &Key) -> usize {
    total(rows.map(|(_, v)| v).map(move |v| {
        let closed = v.1.done();
        v.0.iter()
            .filter(|(d, _)| Some(*d) != closed)
            .filter(|(_, p)| p.0.has(key))
            .count()
    }))
}

pub enum Status<D> {
    Done(D),
    Open,
}
impl<D> Status<D> {
    fn done(&self) -> Option<&D> {
        match self {
            Status::Done(d) => Some(d),
            Status::Open => None,
        }
    }
}

#[inline]
#[track_caller]
fn add(a: usize, b: usize) -> usize {
    match a.checked_add(b) {
        Some(x) => x,
        None => a.saturating_add(b),
    }
}

#[cfg(all(test, not(profile)))]
mod tests {
    use super::*;
    fn time() -> Time {
        Time {
            date: 0,
            secs: 0,
            frac: 0,
        }
    }
    fn key(i: u32) -> Key {
        let mut k = [0; 20];
        k[16..].copy_from_slice(&i.to_be_bytes());
        k
    }
    fn tracker(tree: bool, closed: bool, hit: bool) -> Tracker {
        let rows: Vec<_> = (0..32)
            .filter(|&i| i != 20 || hit)
            .map(|i| (key(i), time()))
            .collect();
        let first = if tree {
            L1Map::Large(rows.into_iter().collect())
        } else {
            let mut ring = VecDeque::with_capacity(32);
            ring.extend((0..15).map(|_| (key(0), time())));
            ring.extend(rows[..16].iter().copied());
            ring.drain(..15);
            ring.extend(rows[16..].iter().copied());
            assert!(!ring.as_slices().1.is_empty());
            L1Map::Small(ring)
        };
        let pair = Votes(first, L1Map::Small([((), time())].into()));
        let m = if tree {
            L1Map::Large([((), pair)].into())
        } else {
            L1Map::Small([((), pair)].into())
        };
        Tracker(
            m,
            if closed {
                Status::Done(())
            } else {
                Status::Open
            },
        )
    }
    #[test]
    fn layout_and_discriminant() {
        assert_eq!(size_of::<(Key, Tracker)>(), 64);
        assert_eq!(std::mem::offset_of!(Tracker, 1), 32);
        assert_eq!(size_of::<((), Votes)>(), 64);
        assert_eq!(size_of::<(Key, Time)>(), 32);
        assert_eq!(size_of::<L1MapIter<'_, Key, Tracker>>(), 72);
        for tree in [true, false] {
            for closed in [true, false] {
                for hit in [true, false] {
                    let m = L1Map::Small([(key(0), tracker(tree, closed, hit))].into());
                    assert_eq!(count(m.iter(), &key(20)), usize::from(!closed && hit));
                    assert_eq!(count(m.iter(), &key(32)), 0);
                }
            }
        }
    }
    #[test]
    fn threshold_and_overflow() {
        let mut rows = BTreeMap::new();
        assert_eq!(count(L1Map::Large(BTreeMap::new()).iter(), &key(20)), 0);
        for i in 1..=2201 {
            rows.insert(key(i), tracker(i % 2 == 0, false, true));
            if i >= 2199 {
                let map = L1Map::Large(rows);
                let n = count(map.iter(), &key(20));
                assert_eq!(n, i as usize);
                assert_eq!(n > 0x897, i >= 2200);
                let L1Map::Large(next) = map else {
                    unreachable!()
                };
                rows = next;
            }
        }
        assert_eq!(total([usize::MAX - 1, 1, 1].into_iter()), usize::MAX);
    }
}
