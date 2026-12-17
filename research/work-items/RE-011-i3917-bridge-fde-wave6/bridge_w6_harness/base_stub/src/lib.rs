#![forbid(unsafe_code)]
#![allow(dead_code)]

//! Clean-room Linux x86-64 Node #115 `bridge` (`#3917`) Wave 6 collection types
//! (`WithdrawalKey`, `L1Map`, `InnerVal64`, `PendingWithdrawalEntry`, `VoteTableEntry`).

use std::collections::{BTreeMap, VecDeque};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct WithdrawalKey {
    pub user: [u8; 20],
    pub nonce: u64,
}

pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

pub struct InnerVal64 {
    pub a: L1Map<[u8; 20], [u8; 12]>,
    pub b: [u64; 4],
}

/// 72-byte value for `0x3ce4f30` (`Option` niche tag == 2 at offset `+0x00`).
pub struct PendingWithdrawalEntry {
    pub decided: Option<[u64; 4]>,
    pub votes: L1Map<WithdrawalKey, InnerVal64>,
}

/// 72-byte value for `0x3ce8580` (`Option` niche tag == `0x8000_0000_0000_0001` at offset `+0x00`).
pub struct VoteTableEntry {
    pub votes: L1Map<WithdrawalKey, InnerVal64>,
    pub extra: [u64; 5],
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
    use std::mem::{align_of, size_of};

    fn remove_l1<K: Ord, V>(map: &mut L1Map<K, V>, key: &K) -> Option<V> {
        let res = match map {
            L1Map::Small(dq) => {
                let idx = dq.binary_search_by(|(k, _)| k.cmp(key)).ok()?;
                dq.remove(idx).map(|(_, v)| v)
            }
            L1Map::Large(bt) => bt.remove(key),
        };
        maybe_shrink(map);
        res
    }

    #[test]
    fn node115_wave6_layouts() {
        assert_eq!(size_of::<WithdrawalKey>(), 32);
        assert_eq!(align_of::<WithdrawalKey>(), 8);
        assert_eq!(size_of::<InnerVal64>(), 64);
        assert_eq!(size_of::<PendingWithdrawalEntry>(), 72);
        assert_eq!(size_of::<Option<PendingWithdrawalEntry>>(), 72);
        assert_eq!(size_of::<VoteTableEntry>(), 72);
        assert_eq!(size_of::<Option<VoteTableEntry>>(), 72);
        assert_eq!(size_of::<(WithdrawalKey, PendingWithdrawalEntry)>(), 104);
        assert_eq!(size_of::<(WithdrawalKey, VoteTableEntry)>(), 104);
    }

    #[test]
    fn remove_small_and_large_with_demotion_at_32() {
        let mut bt = BTreeMap::new();
        for i in 0u64..33 {
            let k = WithdrawalKey { user: [i as u8; 20], nonce: i };
            let v = PendingWithdrawalEntry {
                decided: Some([i; 4]),
                votes: L1Map::Small(VecDeque::new()),
            };
            bt.insert(k, v);
        }
        let mut map = L1Map::Large(bt);
        let k0 = WithdrawalKey { user: [0u8; 20], nonce: 0 };
        let k1 = WithdrawalKey { user: [1u8; 20], nonce: 1 };
        let missing = WithdrawalKey { user: [99u8; 20], nonce: 99 };
        assert!(remove_l1(&mut map, &missing).is_none());
        // 33 -> 32 stays Large
        assert_eq!(remove_l1(&mut map, &k0).unwrap().decided, Some([0; 4]));
        assert!(matches!(map, L1Map::Large(ref t) if t.len() == 32));
        // 32 -> 31 demotes to Small
        assert_eq!(remove_l1(&mut map, &k1).unwrap().decided, Some([1; 4]));
        assert!(matches!(map, L1Map::Small(ref dq) if dq.len() == 31));
        // Small path removal
        let k2 = WithdrawalKey { user: [2u8; 20], nonce: 2 };
        assert_eq!(remove_l1(&mut map, &k2).unwrap().decided, Some([2; 4]));
        assert!(matches!(map, L1Map::Small(ref dq) if dq.len() == 30));
    }

    #[test]
    fn remove_vote_table_entry_both_forms() {
        let mut dq = VecDeque::new();
        for i in 0u64..4 {
            let k = WithdrawalKey { user: [i as u8; 20], nonce: i };
            let v = VoteTableEntry {
                votes: L1Map::Small(VecDeque::new()),
                extra: [i; 5],
            };
            dq.push_back((k, v));
        }
        let mut map = L1Map::Small(dq);
        let k2 = WithdrawalKey { user: [2u8; 20], nonce: 2 };
        let removed = remove_l1(&mut map, &k2).unwrap();
        assert_eq!(removed.extra, [2; 5]);
        assert!(remove_l1(&mut map, &k2).is_none());
    }
}
