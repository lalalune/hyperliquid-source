#![forbid(unsafe_code)]

//! Clean-room Rust reconstruction of 3 previously uncompared first-party
//! Node #115 `staking` (#3928) `L1Set`/`L1Map` drop glue FDEs (`+911 B`):
//!
//! 1. `0x3cedcd0` (`171 B`, 2 relocs): `drop_in_place<L1Set<TimeKey>>`
//! 2. `0x3cf5c30` (`362 B`, 7 relocs): `drop_in_place<PairMaps>`
//!    (`L1Map<[u8; 32], ()>` + `L1Set<TimeKey>`)
//! 3. `0x3d05970` (`378 B`, 7 relocs): `drop_in_place<Option<PairMapsOpt>>`

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::hint::black_box;
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct TimeKey(pub i32, pub u32, pub u32);

pub enum L1Set<T> {
    Small(VecDeque<T>),
    Large(BTreeSet<T>),
}

pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

pub struct PairMaps {
    pub a: L1Map<[u8; 32], ()>,
    pub b: L1Set<TimeKey>,
}

pub struct PairMapsOpt {
    pub a: L1Map<[u8; 32], ()>,
    pub b: L1Set<TimeKey>,
}

#[inline(never)]
pub fn drain_tk1(m: BTreeSet<TimeKey>) {
    for x in m {
        black_box(x);
    }
}

#[inline(never)]
pub fn drain_tk2(m: BTreeSet<TimeKey>) {
    for x in m {
        black_box(x);
    }
}

#[inline(never)]
pub fn drain_tk3(m: BTreeSet<TimeKey>) {
    for x in m {
        black_box(x);
    }
}

#[inline(never)]
pub fn drain_k32_1(m: BTreeMap<[u8; 32], ()>) {
    for x in m {
        black_box(x);
    }
}

#[inline(never)]
pub fn drain_k32_2(m: BTreeMap<[u8; 32], ()>) {
    for x in m {
        black_box(x);
    }
}

#[inline(never)]
pub fn drain_k32_3(m: BTreeMap<[u8; 32], ()>) {
    for x in m {
        black_box(x);
    }
}

#[inline(never)]
pub fn drop_s(x: &mut Option<L1Set<TimeKey>>) {
    let _ = x.take();
}

#[inline(never)]
pub fn drop_p(x: &mut Option<PairMaps>) {
    let _ = x.take();
}

#[inline(never)]
pub fn drop_op(x: &mut Option<Option<PairMapsOpt>>) {
    let _ = x.take();
}

fn main() {
    let mut s: Option<L1Set<TimeKey>> = black_box(None);
    drop_s(&mut s);
    let mut p: Option<PairMaps> = black_box(None);
    drop_p(&mut p);
    let mut op: Option<Option<PairMapsOpt>> = black_box(None);
    drop_op(&mut op);

    let f1: fn(L1Set<TimeKey>) = |x| drop(x);
    let f2: fn(PairMaps) = |x| drop(x);
    let f3: fn(Option<PairMapsOpt>) = |x| drop(x);
    black_box((f1, f2, f3));

    drain_tk1(black_box(BTreeSet::new()));
    drain_tk2(black_box(BTreeSet::new()));
    drain_tk3(black_box(BTreeSet::new()));
    drain_k32_1(black_box(BTreeMap::new()));
    drain_k32_2(black_box(BTreeMap::new()));
    drain_k32_3(black_box(BTreeMap::new()));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_layouts_and_drops() {
        assert_eq!(std::mem::size_of::<TimeKey>(), 12);
        assert_eq!(std::mem::size_of::<L1Set<TimeKey>>(), 32);
        assert_eq!(std::mem::size_of::<PairMaps>(), 64);
        assert_eq!(std::mem::size_of::<Option<PairMapsOpt>>(), 64);

        let mut set_large = BTreeSet::new();
        set_large.insert(TimeKey(1, 2, 3));
        let mut s = Some(L1Set::Large(set_large));
        drop_s(&mut s);
        assert!(s.is_none());

        let mut map_large = BTreeMap::new();
        map_large.insert([7u8; 32], ());
        let mut p = Some(PairMaps {
            a: L1Map::Large(map_large),
            b: L1Set::Small(VecDeque::from([TimeKey(4, 5, 6)])),
        });
        drop_p(&mut p);
        assert!(p.is_none());

        let mut op = Some(Some(PairMapsOpt {
            a: L1Map::Small(VecDeque::from([([9u8; 32], ())])),
            b: L1Set::Large(BTreeSet::from([TimeKey(7, 8, 9)])),
        }));
        drop_op(&mut op);
        assert!(op.is_none());
    }
}
