//! Clean-room safe Rust reconstruction of 6 previously uncompared node #115 `bridge` (#3917)
//! collection-monomorphization FDEs (+3,355 B, 0 non-reloc diffs, 100.00% raw-equal after
//! zero-peeking relocation placement):
//! 1. `0x4d38b00..0x4d38c10` (272 B): `BTreeMap<BridgeReqKey, [u64; 8]>` linear node search
//! 2. `0x57facc0..0x57fadf7` (311 B): `VecDeque<(EthEventId, [u64; 9])>::binary_search_by`
//! 3. `0x57e5d80..0x57e5f38` (440 B): `slice::binary_search_by` on `[(EthEventId, [u64; 9])]`
//! 4. `0x514e940..0x514ec38` (760 B): `BTreeMap<[u8; 20], [u64; 4]>::retain` `ExtractIf::next` (copy 1)
//! 5. `0x514ec40..0x514ef38` (760 B): `BTreeMap<[u8; 20], [u64; 4]>::retain` `ExtractIf::next` (copy 2)
//! 6. `0x57f96f0..0x57f9a1c` (812 B): `VecDeque<(BridgeReqKey, [u64; 8])>::binary_search_by_key`
//!
//! Independently authored with `#![forbid(unsafe_code)]` and zero external dependencies.
//! Compiled with `rustc 1.95.0 --edition=2021 --crate-type=bin -C opt-level=3 -C overflow-checks=yes -C lto=thin -C codegen-units=16 --emit=obj`.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum EventType {
    Deposit,
    Withdrawal,
    ValidatorSetUpdate,
    Other3,
    Other4,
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

impl<K: Ord, V> L1Map<K, V> {
    #[inline(never)]
    pub fn retain<F: FnMut(&K, &mut V) -> bool>(&mut self, mut f: F) {
        match self {
            Self::Small(vd) => vd.retain_mut(|(k, v)| f(k, v)),
            Self::Large(bt) => bt.retain(f),
        }
    }
}

#[inline(never)]
pub fn retain_sigs_1(m: &mut L1Map<[u8; 20], [u64; 4]>, active: &BTreeSet<[u8; 20]>) {
    m.retain(|k, _| active.contains(k));
}

#[inline(never)]
pub fn retain_sigs_2(m: &mut L1Map<[u8; 20], [u64; 4]>, active: &BTreeSet<[u8; 20]>) {
    m.retain(|k, _| active.contains(k));
}

#[inline(never)]
pub fn remove_sig_a(bt: &mut BTreeMap<[u8; 20], [u64; 4]>, k: &[u8; 20]) -> Option<[u64; 4]> {
    bt.remove(k)
}

#[inline(never)]
pub fn remove_sig_b(
    bt: &mut BTreeMap<[u8; 20], [u64; 4]>,
    k: &[u8; 20],
) -> Option<([u8; 20], [u64; 4])> {
    bt.remove_entry(k)
}

#[inline(never)]
pub fn l1_eth_get_mut<'a>(
    m: &'a mut L1Map<EthEventId, [u64; 9]>,
    k: &EthEventId,
) -> Option<&'a mut [u64; 9]> {
    match m {
        L1Map::Small(vd) => {
            let i = vd.binary_search_by(|(ek, _)| ek.cmp(k)).ok()?;
            Some(&mut vd[i].1)
        }
        L1Map::Large(bt) => bt.get_mut(k),
    }
}

#[inline(never)]
pub fn l1_eth_insert(
    m: &mut L1Map<EthEventId, [u64; 9]>,
    k: EthEventId,
    v: [u64; 9],
) -> Option<[u64; 9]> {
    match m {
        L1Map::Small(vd) => match vd.binary_search_by(|(ek, _)| ek.cmp(&k)) {
            Ok(i) => Some(std::mem::replace(&mut vd[i].1, v)),
            Err(i) => {
                vd.insert(i, (k, v));
                None
            }
        },
        L1Map::Large(bt) => bt.insert(k, v),
    }
}

#[inline(never)]
pub fn bsearch_req_vd(
    vd: &VecDeque<(BridgeReqKey, [u64; 8])>,
    k: &BridgeReqKey,
) -> Result<usize, usize> {
    vd.binary_search_by(|(rk, _)| rk.cmp(k))
}

#[inline(never)]
pub fn bt_req_insert(
    bt: &mut BTreeMap<BridgeReqKey, [u64; 8]>,
    k: BridgeReqKey,
    v: [u64; 8],
) -> Option<[u64; 8]> {
    bt.insert(k, v)
}

#[inline(never)]
pub fn bt_req_remove(
    bt: &mut BTreeMap<BridgeReqKey, [u64; 8]>,
    k: &BridgeReqKey,
) -> Option<[u64; 8]> {
    bt.remove(k)
}

#[inline(never)]
pub fn bt_req_get<'a>(
    bt: &'a BTreeMap<BridgeReqKey, [u64; 8]>,
    k: &BridgeReqKey,
) -> Option<&'a [u64; 8]> {
    bt.get(k)
}

#[inline(never)]
pub fn bt_req_get_mut<'a>(
    bt: &'a mut BTreeMap<BridgeReqKey, [u64; 8]>,
    k: &BridgeReqKey,
) -> Option<&'a mut [u64; 8]> {
    bt.get_mut(k)
}

#[allow(dead_code)]
fn main() {
    let mut m: L1Map<[u8; 20], [u64; 4]> = L1Map::Small(VecDeque::new());
    let s: BTreeSet<[u8; 20]> = BTreeSet::new();
    retain_sigs_1(std::hint::black_box(&mut m), std::hint::black_box(&s));
    retain_sigs_2(std::hint::black_box(&mut m), std::hint::black_box(&s));
    let mut bm: BTreeMap<[u8; 20], [u64; 4]> = BTreeMap::new();
    let _ = std::hint::black_box(remove_sig_a(
        std::hint::black_box(&mut bm),
        std::hint::black_box(&[0; 20]),
    ));
    let _ = std::hint::black_box(remove_sig_b(
        std::hint::black_box(&mut bm),
        std::hint::black_box(&[1; 20]),
    ));

    let mut m2: L1Map<EthEventId, [u64; 9]> = L1Map::Small(VecDeque::new());
    let k1 = EthEventId {
        block_number: 0,
        t: 0,
        event_type: EventType::Deposit,
        log_index: 0,
        tx_hash: [0; 32],
    };
    let _ = std::hint::black_box(l1_eth_get_mut(
        std::hint::black_box(&mut m2),
        std::hint::black_box(&k1),
    ));
    let _ = std::hint::black_box(l1_eth_insert(
        std::hint::black_box(&mut m2),
        std::hint::black_box(k1),
        std::hint::black_box([0; 9]),
    ));

    let vd_req: VecDeque<(BridgeReqKey, [u64; 8])> = VecDeque::new();
    let k2 = BridgeReqKey {
        user: [0; 20],
        nonce: 0,
    };
    let _ = std::hint::black_box(bsearch_req_vd(
        std::hint::black_box(&vd_req),
        std::hint::black_box(&k2),
    ));

    let mut br: BTreeMap<BridgeReqKey, [u64; 8]> = BTreeMap::new();
    let _ = std::hint::black_box(bt_req_insert(
        std::hint::black_box(&mut br),
        std::hint::black_box(k2),
        std::hint::black_box([0; 8]),
    ));
    let _ = std::hint::black_box(bt_req_remove(
        std::hint::black_box(&mut br),
        std::hint::black_box(&k2),
    ));
    let _ = std::hint::black_box(bt_req_get(
        std::hint::black_box(&br),
        std::hint::black_box(&k2),
    ));
    let _ = std::hint::black_box(bt_req_get_mut(
        std::hint::black_box(&mut br),
        std::hint::black_box(&k2),
    ));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn eth_event_id_ord_and_l1_map_insert_lookup() {
        let mut m = L1Map::Small(VecDeque::new());
        let k1 = EthEventId {
            block_number: 10,
            t: 1,
            event_type: EventType::Deposit,
            log_index: 0,
            tx_hash: [0x11; 32],
        };
        let k2 = EthEventId {
            block_number: 10,
            t: 1,
            event_type: EventType::Withdrawal,
            log_index: 0,
            tx_hash: [0x00; 32],
        };
        assert!(k1 < k2);
        assert_eq!(l1_eth_insert(&mut m, k2, [2; 9]), None);
        assert_eq!(l1_eth_insert(&mut m, k1, [1; 9]), None);
        assert_eq!(l1_eth_get_mut(&mut m, &k1).copied(), Some([1; 9]));
        assert_eq!(l1_eth_get_mut(&mut m, &k2).copied(), Some([2; 9]));
    }

    #[test]
    fn bridge_req_key_bsearch_and_btree_ops() {
        let k1 = BridgeReqKey { user: [0x11; 20], nonce: 1 };
        let k2 = BridgeReqKey { user: [0x11; 20], nonce: 2 };
        let k3 = BridgeReqKey { user: [0x22; 20], nonce: 0 };
        let mut vd = VecDeque::new();
        vd.push_back((k1, [1; 8]));
        vd.push_back((k3, [3; 8]));
        assert_eq!(bsearch_req_vd(&vd, &k1), Ok(0));
        assert_eq!(bsearch_req_vd(&vd, &k2), Err(1));
        assert_eq!(bsearch_req_vd(&vd, &k3), Ok(1));

        let mut bt = BTreeMap::new();
        assert_eq!(bt_req_insert(&mut bt, k1, [7; 8]), None);
        assert_eq!(bt_req_get(&bt, &k1), Some(&[7; 8]));
        assert_eq!(bt_req_remove(&mut bt, &k1), Some([7; 8]));
        assert_eq!(bt_req_get(&bt, &k1), None);
    }

    #[test]
    fn l1_map_retain_filters_by_active_validator_set() {
        let mut bt = BTreeMap::new();
        bt.insert([0x11; 20], [1; 4]);
        bt.insert([0x22; 20], [2; 4]);
        let mut m = L1Map::Large(bt);
        let mut active = BTreeSet::new();
        active.insert([0x22; 20]);
        retain_sigs_1(&mut m, &active);
        match m {
            L1Map::Large(map) => {
                assert_eq!(map.len(), 1);
                assert_eq!(map.get(&[0x22; 20]), Some(&[2; 4]));
            }
            _ => panic!("expected Large"),
        }
    }
}
