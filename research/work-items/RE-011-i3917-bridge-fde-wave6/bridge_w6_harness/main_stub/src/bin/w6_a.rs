#![forbid(unsafe_code)]

use base_stub::{L1Map, PendingWithdrawalEntry, VoteTableEntry, WithdrawalKey, maybe_shrink};
use std::collections::{BTreeMap, VecDeque, btree_map};
use std::hint::black_box;
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static ALLOC: Jemalloc = Jemalloc;

#[inline(never)]
fn remove_pending_withdrawal(
    map: &mut L1Map<WithdrawalKey, PendingWithdrawalEntry>,
    key: &WithdrawalKey,
) -> Option<PendingWithdrawalEntry> {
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

#[inline(never)]
fn remove_vote_entry(
    map: &mut L1Map<WithdrawalKey, VoteTableEntry>,
    key: &WithdrawalKey,
) -> Option<VoteTableEntry> {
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

mod outlines {
    use super::*;

    #[inline(never)]
    pub fn pw_v1(
        it: btree_map::IntoIter<WithdrawalKey, PendingWithdrawalEntry>,
    ) -> Vec<(WithdrawalKey, PendingWithdrawalEntry)> {
        it.collect()
    }

    #[inline(never)]
    pub fn pw_v2(
        it: btree_map::IntoIter<WithdrawalKey, PendingWithdrawalEntry>,
        out: &mut Vec<Vec<(WithdrawalKey, PendingWithdrawalEntry)>>,
    ) {
        out.push(it.collect());
    }

    #[inline(never)]
    pub fn pw_it1(it: btree_map::IntoIter<WithdrawalKey, PendingWithdrawalEntry>) {
        black_box(1u64);
        drop(it);
    }

    #[inline(never)]
    pub fn pw_it2(it: btree_map::IntoIter<WithdrawalKey, PendingWithdrawalEntry>) {
        black_box(2u64);
        drop(it);
    }

    #[inline(never)]
    pub fn pw_o1(x: Option<PendingWithdrawalEntry>) {
        black_box(1u64);
        drop(x);
    }

    #[inline(never)]
    pub fn pw_o2(x: Option<PendingWithdrawalEntry>) {
        black_box(2u64);
        drop(x);
    }

    #[inline(never)]
    pub fn vt_v1(
        it: btree_map::IntoIter<WithdrawalKey, VoteTableEntry>,
    ) -> Vec<(WithdrawalKey, VoteTableEntry)> {
        it.collect()
    }

    #[inline(never)]
    pub fn vt_v2(
        it: btree_map::IntoIter<WithdrawalKey, VoteTableEntry>,
        out: &mut Vec<Vec<(WithdrawalKey, VoteTableEntry)>>,
    ) {
        out.push(it.collect());
    }

    #[inline(never)]
    pub fn vt_it1(it: btree_map::IntoIter<WithdrawalKey, VoteTableEntry>) {
        black_box(1u64);
        drop(it);
    }

    #[inline(never)]
    pub fn vt_it2(it: btree_map::IntoIter<WithdrawalKey, VoteTableEntry>) {
        black_box(2u64);
        drop(it);
    }

    #[inline(never)]
    pub fn vt_o1(x: Option<VoteTableEntry>) {
        black_box(1u64);
        drop(x);
    }

    #[inline(never)]
    pub fn vt_o2(x: Option<VoteTableEntry>) {
        black_box(2u64);
        drop(x);
    }
}

fn main() {
    let mut m_pw = black_box(L1Map::Small(VecDeque::<(WithdrawalKey, PendingWithdrawalEntry)>::new()));
    let mut m_vt = black_box(L1Map::Small(VecDeque::<(WithdrawalKey, VoteTableEntry)>::new()));
    let k = black_box(WithdrawalKey { user: [0; 20], nonce: 0 });
    let f_pw: fn(&mut L1Map<WithdrawalKey, PendingWithdrawalEntry>, &WithdrawalKey) -> Option<PendingWithdrawalEntry> =
        remove_pending_withdrawal;
    let f_vt: fn(&mut L1Map<WithdrawalKey, VoteTableEntry>, &WithdrawalKey) -> Option<VoteTableEntry> =
        remove_vote_entry;
    std::mem::forget(black_box(black_box(f_pw)(&mut m_pw, &k)));
    std::mem::forget(black_box(black_box(f_vt)(&mut m_vt, &k)));
    std::mem::forget(m_pw);
    std::mem::forget(m_vt);

    std::mem::forget(black_box(outlines::pw_v1(black_box(BTreeMap::new().into_iter()))));
    let mut o_pw = black_box(Vec::new());
    outlines::pw_v2(black_box(BTreeMap::new().into_iter()), &mut o_pw);
    std::mem::forget(o_pw);
    outlines::pw_it1(black_box(BTreeMap::new().into_iter()));
    outlines::pw_it2(black_box(BTreeMap::new().into_iter()));
    outlines::pw_o1(black_box(None));
    outlines::pw_o2(black_box(None));

    std::mem::forget(black_box(outlines::vt_v1(black_box(BTreeMap::new().into_iter()))));
    let mut o_vt = black_box(Vec::new());
    outlines::vt_v2(black_box(BTreeMap::new().into_iter()), &mut o_vt);
    std::mem::forget(o_vt);
    outlines::vt_it1(black_box(BTreeMap::new().into_iter()));
    outlines::vt_it2(black_box(BTreeMap::new().into_iter()));
    outlines::vt_o1(black_box(None));
    outlines::vt_o2(black_box(None));
}
