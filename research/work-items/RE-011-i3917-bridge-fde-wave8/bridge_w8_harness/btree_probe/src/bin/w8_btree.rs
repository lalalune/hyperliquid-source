#![forbid(unsafe_code)]
#![allow(dead_code)]

use base_bt::{BridgeReqKey, EthEventId, InnerVal64C, L1Map, NoVoter, WithdrawalKey, WithdrawalTerms};
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static ALLOC: Jemalloc = Jemalloc;

enum Decided<T> {
    Decided(T),
    Undecided,
}

struct DepositVotes72 {
    decided: Decided<BridgeReqKey>,
    votes: L1Map<BridgeReqKey, InnerVal64C>,
}

struct Sig72([u64; 9]);

struct VotersSig {
    soft: L1Map<[u8; 32], Sig72>,
    hard: L1Map<NoVoter, Sig72>,
}

struct VotersUnit {
    soft: L1Map<[u8; 32], ()>,
    hard: L1Map<NoVoter, ()>,
}

struct VotesSig {
    decided: Decided<WithdrawalTerms>,
    votes: L1Map<WithdrawalTerms, VotersSig>,
}

struct VotesUnit {
    decided: Decided<[u8; 32]>,
    votes: L1Map<[u8; 32], VotersUnit>,
}

#[inline(never)]
fn ins_eth_dv(m: &mut BTreeMap<EthEventId, DepositVotes72>, k: EthEventId, v: DepositVotes72) -> Option<DepositVotes72> {
    m.insert(k, v)
}

#[inline(never)]
fn rem_eth_dv(m: &mut BTreeMap<EthEventId, DepositVotes72>, k: &EthEventId) -> Option<DepositVotes72> {
    m.remove(k)
}

#[inline(never)]
fn ins_wk_sig(m: &mut BTreeMap<WithdrawalKey, VotesSig>, k: WithdrawalKey, v: VotesSig) -> Option<VotesSig> {
    m.insert(k, v)
}

#[inline(never)]
fn ins_wk_unit(m: &mut BTreeMap<WithdrawalKey, VotesUnit>, k: WithdrawalKey, v: VotesUnit) -> Option<VotesUnit> {
    m.insert(k, v)
}

fn empty_dv() -> DepositVotes72 {
    DepositVotes72 {
        decided: Decided::Undecided,
        votes: L1Map::Small(VecDeque::new()),
    }
}

fn empty_vsig() -> VotesSig {
    VotesSig {
        decided: Decided::Undecided,
        votes: L1Map::Small(VecDeque::new()),
    }
}

fn empty_vunit() -> VotesUnit {
    VotesUnit {
        decided: Decided::Undecided,
        votes: L1Map::Small(VecDeque::new()),
    }
}

fn main() {
    let mut m1 = black_box(BTreeMap::new());
    let k1 = black_box(EthEventId { a: 0, h: [0; 32], b: 0, c: 0, d: 0 });
    black_box(ins_eth_dv(&mut m1, k1, black_box(empty_dv())));
    black_box(rem_eth_dv(&mut m1, &k1));

    let mut m2 = black_box(BTreeMap::new());
    let wk = black_box(WithdrawalKey { user: [0; 20], nonce: 0 });
    black_box(ins_wk_sig(&mut m2, wk, black_box(empty_vsig())));

    let mut m3 = black_box(BTreeMap::new());
    black_box(ins_wk_unit(&mut m3, wk, black_box(empty_vunit())));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn eth_event_btree_insert_split_and_remove() {
        let mut m = BTreeMap::new();
        for i in 0u64..40 {
            let k = EthEventId { a: i, h: [i as u8; 32], b: i * 2, c: i * 3, d: i * 5 };
            assert!(ins_eth_dv(&mut m, k, empty_dv()).is_none());
        }
        assert_eq!(m.len(), 40);
        for i in (0u64..40).step_by(2) {
            let k = EthEventId { a: i, h: [i as u8; 32], b: i * 2, c: i * 3, d: i * 5 };
            assert!(rem_eth_dv(&mut m, &k).is_some());
        }
        assert_eq!(m.len(), 20);
    }

    #[test]
    fn withdrawal_btree_insert_splits_both_variants() {
        let mut ms = BTreeMap::new();
        let mut mu = BTreeMap::new();
        for i in 0u64..32 {
            let wk = WithdrawalKey { user: [i as u8; 20], nonce: i };
            assert!(ins_wk_sig(&mut ms, wk, empty_vsig()).is_none());
            assert!(ins_wk_unit(&mut mu, wk, empty_vunit()).is_none());
        }
        assert_eq!(ms.len(), 32);
        assert_eq!(mu.len(), 32);
    }
}
