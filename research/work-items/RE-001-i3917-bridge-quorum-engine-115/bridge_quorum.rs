//! Clean-room safe Rust reconstruction of node #115 `bridge` (#3917) validator stake quorum
//! engine:
//! - `has_quorum_u128` (`0x422e0f0..0x422e273`, 387 B)
//! - `sum_votes` (`0x4351520..0x43516c2`, 418 B)
//! - `vd_bsearch` (`0x455abb0..0x455ad9c`, 492 B & CGU-2 copy `0x57f5ee0..0x57f60cc`, 492 B)
//!
//! Independently authored with `#![forbid(unsafe_code)]` and zero external dependencies.
//! Compiled with `rustc 1.95.0 --edition=2021 --crate-type=bin -C opt-level=3 -C overflow-checks=yes -C codegen-units=1 --emit=obj`.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, VecDeque};

#[repr(C)]
pub struct Pair {
    pub key: [u64; 4],
    pub stake: u64,
}

#[repr(u64)]
pub enum MapIter<'a> {
    Empty = 0,
    Tree([u64; 7]) = 1,
    Deque(std::collections::vec_deque::Iter<'a, Pair>) = 2,
}

#[repr(C)]
pub struct StakesIter<'a> {
    pub inner: MapIter<'a>,
    pub len: usize,
}

/// Hybrid small-`VecDeque` / large-`BTreeMap` ordered map matching node #115's niche-tagged layout.
pub enum HlMap<K, V> {
    Small(VecDeque<(K, V)>),
    BTree(BTreeMap<K, V>),
}

impl<K: Ord, V> HlMap<K, V> {
    #[inline]
    pub fn get(&self, key: &K) -> Option<&V> {
        match self {
            Self::Small(vd) => {
                let idx = vd_bsearch(vd, key).ok()?;
                vd.get(idx).map(|(_, v)| v)
            }
            Self::BTree(bt) => bt.get(key),
        }
    }
}

/// Binary search over sorted `VecDeque<(K, V)>` (`0x455abb0` & `0x57f5ee0`, 492 B).
#[inline(never)]
pub fn vd_bsearch<K: Ord, V>(vd: &VecDeque<(K, V)>, key: &K) -> Result<usize, usize> {
    vd.binary_search_by_key(&key, |(k, _)| k)
}

#[repr(C)]
pub struct VotesIter {
    pub raw: [u64; 9],
}

#[inline(never)]
fn votes_next(it: &mut VotesIter) -> Option<&'static [u8; 32]> {
    let _ = std::hint::black_box(it);
    std::hint::black_box(None)
}

impl Iterator for VotesIter {
    type Item = &'static [u8; 32];
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        votes_next(self)
    }
}

#[repr(C)]
pub struct VotesFilterMap<'a> {
    pub iter: VotesIter,
    pub stakes: &'a HlMap<[u8; 32], u64>,
}

/// Sum stakes of voting validators with checked `u64` overflow (`0x4351520`, 418 B).
#[inline(never)]
pub fn sum_votes(fm: &mut VotesFilterMap<'_>) -> Option<u64> {
    let stakes = fm.stakes;
    fm.iter
        .by_ref()
        .filter_map(|k| stakes.get(k))
        .try_fold(0u64, |acc, &stake| acc.checked_add(stake))
}

#[inline(never)]
fn next_slow<'a>(iter: &mut StakesIter<'a>) -> Option<(&'a [u64; 4], &'a u64)> {
    let _ = std::hint::black_box(iter);
    std::hint::black_box(None)
}

impl<'a> Iterator for StakesIter<'a> {
    type Item = (&'a [u64; 4], &'a u64);
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        match &mut self.inner {
            MapIter::Deque(it) => it.next().map(|p| (&p.key, &p.stake)),
            _ => next_slow(self),
        }
    }
}

/// 128-bit validator stake quorum check: `2 * total_stake < 3 * voted_stake` (`0x422e0f0`, 387 B).
#[inline(never)]
pub fn has_quorum_u128(votes: &mut VotesFilterMap<'_>, all_stakes: StakesIter<'_>) -> bool {
    let voted = sum_votes(votes);
    let mut iter = all_stakes;
    let total = iter.try_fold(0u64, |acc, (_, &stake)| acc.checked_add(stake));
    match (voted, total) {
        (Some(v), Some(t)) => 2u128 * u128::from(t) < 3u128 * u128::from(v),
        _ => false,
    }
}

fn main() {
    let m: HlMap<[u8; 32], u64> = std::hint::black_box(HlMap::Small(VecDeque::new()));
    let mut fm = std::hint::black_box(VotesFilterMap {
        iter: VotesIter { raw: [0; 9] },
        stakes: &m,
    });
    let it = std::hint::black_box(StakesIter {
        inner: MapIter::Empty,
        len: 0,
    });
    let _ = std::hint::black_box(has_quorum_u128(&mut fm, it));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vd_bsearch_finds_exact_and_insertion_points() {
        let mut vd = VecDeque::new();
        let k1 = [1u8; 32];
        let k2 = [2u8; 32];
        let k3 = [3u8; 32];
        vd.push_back((k1, 100u64));
        vd.push_back((k3, 300u64));
        assert_eq!(vd_bsearch(&vd, &k1), Ok(0));
        assert_eq!(vd_bsearch(&vd, &k2), Err(1));
        assert_eq!(vd_bsearch(&vd, &k3), Ok(1));
    }

    #[test]
    fn hl_map_get_works_for_small_and_btree_variants() {
        let k1 = [0x11u8; 32];
        let k2 = [0x22u8; 32];
        let mut vd = VecDeque::new();
        vd.push_back((k1, 42u64));
        let small = HlMap::Small(vd);
        assert_eq!(small.get(&k1), Some(&42));
        assert_eq!(small.get(&k2), None);

        let mut bt = BTreeMap::new();
        bt.insert(k1, 99u64);
        let tree = HlMap::BTree(bt);
        assert_eq!(tree.get(&k1), Some(&99));
        assert_eq!(tree.get(&k2), None);
    }

    #[test]
    fn quorum_arithmetic_boundary_over_u64_max_uses_u128() {
        let mut vd = VecDeque::new();
        vd.push_back(Pair {
            key: [1, 0, 0, 0],
            stake: u64::MAX / 2,
        });
        vd.push_back(Pair {
            key: [2, 0, 0, 0],
            stake: u64::MAX / 2,
        });
        let map = HlMap::Small(VecDeque::new());
        let mut fm = VotesFilterMap {
            iter: VotesIter { raw: [0; 9] },
            stakes: &map,
        };
        let it = StakesIter {
            inner: MapIter::Deque(vd.iter()),
            len: vd.len(),
        };
        // With stubbed votes_next -> None, voted = Some(0) -> 2*total < 0 is false.
        assert!(!has_quorum_u128(&mut fm, it));
    }
}
