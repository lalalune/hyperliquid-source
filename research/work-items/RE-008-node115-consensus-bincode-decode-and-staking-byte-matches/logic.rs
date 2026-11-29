#![forbid(unsafe_code)]
#![allow(dead_code)]
//! Pure first-party `consensus` & `staking` business-logic implementations for Linux x86-64 node #115.
//!
//! Target binary: `artifacts/node/115/hl-node`
//! SHA-256: `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
//!
//! Compiled under `rustc +1.95.0 --edition=2021 --crate-type=lib -C relocation-model=pie
//! -C opt-level=3 -C overflow-checks=yes -C lto=off --emit=obj` linking only our clean-room
//! `logic_stubs` dylib (zero external crates.io dependencies).

use core::hint::black_box;
use core::panic::Location;
use logic_stubs::TimeVal;
use std::collections::{BTreeMap, VecDeque};

// --- consensus: HeartbeatTracker::record_heartbeat_window (0x5a71e20, 185 B) ---

#[repr(C)]
pub struct HeartbeatTracker {
    pub pad0: [u64; 22],      // 0x00..0xb0
    pub inner_b0: [u64; 19],  // 0xb0..0x148
    pub inner_148: [u64; 4],  // 0x148..
}

pub struct HeartbeatWindowArgs<'a> {
    pub it: std::collections::btree_map::Iter<'a, u64, u64>,
    pub f148: &'a [u64; 4],
    pub fb0: &'a [u64; 19],
    pub now: &'a TimeVal,
}

#[inline(never)]
pub fn record_loc(b0: &mut [u64; 19], loc: &'static Location<'static>) {
    black_box((b0, loc));
}

#[inline(never)]
pub fn collect_hb(args: HeartbeatWindowArgs<'_>) -> [u64; 4] {
    black_box(args);
    black_box([0; 4])
}

#[inline(never)]
pub fn consensus_hb_tracker_record_window(
    this: &mut HeartbeatTracker,
    map: &BTreeMap<u64, u64>,
) -> [u64; 4] {
    record_loc(&mut this.inner_b0, Location::caller());
    let now = logic_stubs::get_now();
    collect_hb(HeartbeatWindowArgs {
        it: map.iter(),
        f148: &this.inner_148,
        fb0: &this.inner_b0,
        now: &now,
    })
}

// --- staking: CStaking delegation epoch balance debit & credit (0x42258d0, 348 B & 0x4225a30, 335 B) ---

pub enum L1Map<K, V> {
    BTree(BTreeMap<K, V>),
    Vec(VecDeque<(K, V)>),
}

#[repr(C)]
pub struct DelegationEpochBalance {
    pub min_epoch_balance: u64,
    pub total_balance: u64,
}

#[repr(C)]
pub struct StakingUserState {
    pub pad: [u64; 2],
    pub delegations: L1Map<[u8; 20], DelegationEpochBalance>,
}

#[inline(never)]
fn vd_bsearch(
    vd: &VecDeque<([u8; 20], DelegationEpochBalance)>,
    k: &[u8; 20],
) -> Result<usize, usize> {
    black_box((vd, k));
    black_box(Err(0))
}

impl L1Map<[u8; 20], DelegationEpochBalance> {
    #[inline]
    pub fn get_mut(&mut self, k: &[u8; 20]) -> Option<&mut DelegationEpochBalance> {
        match self {
            L1Map::BTree(m) => m.get_mut(k),
            L1Map::Vec(v) => {
                let idx = vd_bsearch(v, k).ok()?;
                v.get_mut(idx).map(|(_, val)| val)
            }
        }
    }
}

#[repr(u16)]
pub enum StakingBugError {
    PlaceholderA = 0,
    PlaceholderB = 194,
    DelegationBalanceOverflow = 195, // 0xc3
    WidePayload([u64; 14]) = 196,
}

#[inline(never)]
pub fn report_staking_bug(e: StakingBugError) {
    black_box(e);
}

#[inline(never)]
pub fn staking_debit_delegation_epoch_min(
    st: &mut StakingUserState,
    validator: &[u8; 20],
    amount: u64,
) {
    if let Some(entry) = st.delegations.get_mut(validator) {
        let new_total = match entry.total_balance.checked_sub(amount) {
            Some(v) => v,
            None => {
                logic_stubs::bug_log(0, Location::caller());
                0
            }
        };
        entry.total_balance = new_total;
        entry.min_epoch_balance = entry.min_epoch_balance.min(new_total);
    }
}

#[inline(never)]
pub fn staking_credit_delegation_epoch_balance(
    st: &mut StakingUserState,
    validator: &[u8; 20],
    amount: u64,
) {
    if let Some(entry) = st.delegations.get_mut(validator) {
        if let Some(new_total) = entry.total_balance.checked_add(amount) {
            entry.total_balance = new_total;
        } else {
            report_staking_bug(StakingBugError::DelegationBalanceOverflow);
        }
    }
}
