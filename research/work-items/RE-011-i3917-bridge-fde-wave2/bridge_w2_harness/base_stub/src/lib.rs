#![forbid(unsafe_code)]
#![allow(dead_code)]

//! Clean-room Linux x86-64 Node #115 `bridge` (`#3917`) drop-glue collection types
//! (`EthEventId`, `BridgeReqKey`, `L1Map`, `DepositVotes72`, `InnerVal64`).

use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum EventType {
    A,
    B,
    C,
    D,
    E,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct EthEventId {
    pub block_number: u64,
    pub t: u64,
    pub event_type: EventType,
    pub log_index: u64,
    pub tx_hash: [u8; 32],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct BridgeReqKey {
    pub user: [u8; 20],
    pub nonce: u64,
}

pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

pub struct DropLeaf<const N: usize> {
    pub bytes: [u8; N],
}

impl<const N: usize> Drop for DropLeaf<N> {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(false) {
            panic!("unwind");
        }
        black_box(&mut self.bytes);
    }
}

pub struct InnerVal64 {
    pub a: L1Map<[u8; 20], [u8; 12]>,
    pub b: [u64; 4],
}

pub struct DepositVotes72 {
    pub decided: Option<[u64; 4]>,
    pub votes: L1Map<BridgeReqKey, InnerVal64>,
}

pub struct InnerVal64SingleA {
    pub a: L1Map<[u8; 20], [u8; 12]>,
    pub b: [u64; 4],
}

pub struct InnerVal64SingleB {
    pub a: L1Map<[u8; 20], [u8; 12]>,
    pub b: [u64; 4],
}

pub struct DepositVotes72Single {
    pub decided: Option<[u64; 4]>,
    pub votes: L1Map<BridgeReqKey, InnerVal64SingleA>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{align_of, size_of};

    #[test]
    fn node115_bridge_drop_layouts() {
        assert_eq!(size_of::<EthEventId>(), 64);
        assert_eq!(align_of::<EthEventId>(), 8);
        assert_eq!(size_of::<BridgeReqKey>(), 32);
        assert_eq!(align_of::<BridgeReqKey>(), 8);
        assert_eq!(size_of::<InnerVal64>(), 64);
        assert_eq!(size_of::<DepositVotes72>(), 72);
        assert_eq!(size_of::<Option<DepositVotes72>>(), 72);
        assert_eq!(size_of::<Option<L1Map<BridgeReqKey, InnerVal64>>>(), 32);
        assert_eq!(size_of::<(EthEventId, DepositVotes72)>(), 136);
        assert_eq!(size_of::<(BridgeReqKey, InnerVal64)>(), 96);
    }

    #[test]
    fn drop_small_and_large_variants_cleanly() {
        let mut small = VecDeque::new();
        small.push_back((
            BridgeReqKey { user: [7u8; 20], nonce: 1 },
            InnerVal64 { a: L1Map::Small(VecDeque::new()), b: [1, 2, 3, 4] },
        ));
        let dv = DepositVotes72 { decided: Some([9u64; 4]), votes: L1Map::Small(small) };
        drop(Some(dv));
        drop(None::<DepositVotes72>);

        let mut large = BTreeMap::new();
        large.insert(
            BridgeReqKey { user: [8u8; 20], nonce: 2 },
            InnerVal64SingleB { a: L1Map::Large(BTreeMap::new()), b: [5, 6, 7, 8] },
        );
        drop(Some(L1Map::Large(large)));
        drop(None::<L1Map<BridgeReqKey, InnerVal64SingleB>>);
    }
}
