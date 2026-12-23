//! Node 115 bridge deposit event removal. Only the test build is linked.
#![forbid(unsafe_code)]

#[allow(dead_code)]
#[path = "../../../src/bridge/src/small_map.rs"]
mod small_map;
use small_map::SmallMap;
use std::collections::BTreeMap;

// Declaration order from node115-bridge-event-name-decoder.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Event {
    Deposit,
    InvalidatedWithdrawal,
    RequestedWithdrawal,
    FinalizedWithdrawal,
    FinalizedValidatorSetUpdate,
    RequestedValidatorSetUpdateEvent,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Id {
    pub block: u64,
    pub transaction: u64,
    pub event: Event,
    pub index: u64,
    pub hash: [u8; 32],
}

pub struct Amount {
    pub user: [u8; 20],
    pub usd: u64,
}

type Groups = (SmallMap<[u8; 32], ()>, SmallMap<[u8; 20], ()>);
pub struct Votes {
    pub decided: Option<Amount>,
    pub reports: SmallMap<Amount, Groups>,
}

#[inline(never)]
pub fn take(tree: &mut BTreeMap<Id, Votes>, key: &Id) -> Option<Votes> {
    tree.remove(key)
}

#[cfg(not(test))]
#[global_allocator]
static ALLOC: support::Jemalloc = support::Jemalloc;

#[cfg(not(test))]
fn main() {
    // Keep the value destructor available separately for the unwind path.
    #[cfg(not(pair_drop))]
    std::hint::black_box(drop::<Votes> as fn(Votes));
    std::hint::black_box(take as fn(&mut BTreeMap<Id, Votes>, &Id) -> Option<Votes>);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    #[test]
    fn layout() {
        assert_eq!(size_of::<Id>(), 64);
        assert_eq!(offset_of!(Id, event), 56);
        assert_eq!(offset_of!(Id, index), 16);
        assert_eq!(offset_of!(Id, hash), 24);
        assert_eq!(size_of::<Votes>(), 72);
        assert_eq!(size_of::<Option<Votes>>(), 72);
        assert_eq!(offset_of!(Votes, reports), 40);
        assert_eq!(size_of::<(Id, Votes)>(), 136);
    }

    fn row(usd: u64) -> Votes {
        Votes {
            decided: Some(Amount { user: [1; 20], usd }),
            reports: SmallMap::Flat(Default::default()),
        }
    }

    #[test]
    fn ordering_and_exact_hit() {
        let first = Id {
            block: 0,
            transaction: 0,
            event: Event::Deposit,
            index: 0,
            hash: [0; 32],
        };
        let mut tree = BTreeMap::new();
        assert!(take(&mut tree, &first).is_none());
        let keys = [
            first,
            Id {
                hash: [255; 32],
                ..first
            },
            Id {
                index: u64::MAX,
                ..first
            },
            Id {
                event: Event::InvalidatedWithdrawal,
                ..first
            },
            Id {
                transaction: u64::MAX,
                ..first
            },
            Id {
                block: u64::MAX,
                ..first
            },
        ];
        for (i, k) in keys.iter().enumerate().rev() {
            tree.insert(*k, row(i as u64));
        }
        assert!(tree.keys().eq(keys.iter()));
        for (i, k) in keys.iter().enumerate() {
            assert_eq!(take(&mut tree, k).unwrap().decided.unwrap().usd, i as u64);
            assert!(take(&mut tree, k).is_none());
            assert_eq!(tree.len(), keys.len() - i - 1);
        }
    }

    #[test]
    fn drain_multiple_levels() {
        let key = |index| Id {
            block: 9,
            transaction: 4,
            event: Event::Deposit,
            index,
            hash: [6; 32],
        };
        let mut tree = BTreeMap::new();
        for i in 0..257 {
            tree.insert(key(i), row(i));
        }
        assert!(take(&mut tree, &key(257)).is_none());
        for i in 0..257 {
            let id = (i * 67) % 257;
            assert_eq!(take(&mut tree, &key(id)).unwrap().decided.unwrap().usd, id);
        }
        assert!(tree.is_empty());
    }
}
