#![forbid(unsafe_code)]
#![allow(dead_code)]

//! Clean-room Linux x86-64 Node #115 `bridge` (`#3917`) Wave 5 collection types
//! (`L1Map`, `EthEventId`, `BridgeReqKey`, `DepositVotes72`, `DepositVotesEnum72`).

use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;

pub type Address = [u8; 20];
pub type Val32 = [u64; 4];

pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct EthEventId {
    pub a: u64,
    pub h: [u8; 32],
    pub b: u64,
    pub c: u64,
    pub d: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct BridgeReqKey {
    pub user: [u8; 20],
    pub nonce: u64,
}

pub struct DropLeaf<const N: usize>(pub [u8; N]);

impl<const N: usize> Drop for DropLeaf<N> {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(false) {
            panic!("unwind");
        }
        black_box(&mut self.0);
    }
}

pub struct DepositVotes72 {
    pub decided: Option<[u64; 4]>,
    pub votes: L1Map<BridgeReqKey, DropLeaf<64>>,
}

#[inline]
pub fn maybe_shrink<K, V>(map: &mut L1Map<K, V>) {
    if let L1Map::Large(tree) = map
        && tree.len() < 32
    {
        *map = L1Map::Small(std::mem::take(tree).into_iter().collect());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::mem::{align_of, size_of};

    fn retain_l1map<K: Ord, V, F: FnMut(&K, &mut V) -> bool>(map: &mut L1Map<K, V>, mut f: F) {
        match map {
            L1Map::Small(dq) => {
                dq.retain_mut(|(k, v)| f(k, v));
                maybe_shrink(map);
            }
            L1Map::Large(bt) => {
                bt.retain(f);
                maybe_shrink(map);
            }
        }
    }

    #[test]
    fn node115_wave5_layouts() {
        assert_eq!(size_of::<EthEventId>(), 64);
        assert_eq!(align_of::<EthEventId>(), 8);
        assert_eq!(size_of::<DepositVotes72>(), 72);
        assert_eq!(size_of::<Option<DepositVotes72>>(), 72);
        assert_eq!(size_of::<(EthEventId, DepositVotes72)>(), 136);
        assert_eq!(size_of::<L1Map<Address, Val32>>(), 32);
    }

    #[test]
    fn retain_and_demote_threshold_at_32() {
        let mut bt = BTreeMap::new();
        for i in 0u8..40 {
            let mut k = [0u8; 20];
            k[0] = i;
            bt.insert(k, [i as u64; 4]);
        }
        let mut map = L1Map::Large(bt);
        let mut keep = BTreeSet::new();
        for i in 0u8..35 {
            let mut k = [0u8; 20];
            k[0] = i;
            keep.insert(k);
        }
        // 35 >= 32 -> stays Large
        retain_l1map(&mut map, |k, _| keep.contains(k));
        match &map {
            L1Map::Large(t) => assert_eq!(t.len(), 35),
            L1Map::Small(_) => panic!("expected Large at len=35"),
        }
        // Drop 4 more -> 31 < 32 -> demotes to Small
        let mut drop_set = BTreeSet::new();
        for i in 0u8..4 {
            let mut k = [0u8; 20];
            k[0] = i;
            drop_set.insert(k);
        }
        retain_l1map(&mut map, |k, _| !drop_set.contains(k));
        match &map {
            L1Map::Small(dq) => {
                assert_eq!(dq.len(), 31);
                assert_eq!(dq[0].0[0], 4);
                assert_eq!(dq[30].0[0], 34);
            }
            L1Map::Large(_) => panic!("expected Small demotion at len=31"),
        }
    }

    #[test]
    fn remove_and_vec_from_btree_into_iter() {
        let mut bt = BTreeMap::new();
        for i in 0u64..32 {
            let k = EthEventId { a: i, h: [i as u8; 32], b: i, c: 0, d: 1 };
            let v = DepositVotes72 {
                decided: Some([i; 4]),
                votes: L1Map::Small(VecDeque::new()),
            };
            bt.insert(k, v);
        }
        let mut map = L1Map::Large(bt);
        let key0 = EthEventId { a: 0, h: [0u8; 32], b: 0, c: 0, d: 1 };
        let removed = match &mut map {
            L1Map::Large(t) => t.remove(&key0),
            L1Map::Small(_) => unreachable!(),
        };
        assert_eq!(removed.unwrap().decided, Some([0; 4]));
        maybe_shrink(&mut map);
        match map {
            L1Map::Small(dq) => {
                assert_eq!(dq.len(), 31);
                assert_eq!(dq[0].0.a, 1);
            }
            L1Map::Large(_) => panic!("expected Small after removing 32nd entry"),
        }
    }
}
