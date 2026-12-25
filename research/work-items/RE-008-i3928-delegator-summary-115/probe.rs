//! Independent Rust for the #115 staking delegator summary at 0x3c3ae00 (1198 B).
//! State offsets: +0xf0 delegations, +0x228 user balances, +0x268 pending withdrawal
//! summaries (wei, count). Field names are ours. `head`, `mid` and `queue` only pad the
//! state to the offsets the binary reads.
#![allow(dead_code)]
use std::collections::{BTreeMap, VecDeque};
pub use dlg::{Address, Delegations, delegated_wei};

pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

#[inline(never)]
fn search<K: Ord, V>(rows: &VecDeque<(K, V)>, key: &K) -> Result<usize, usize> {
    rows.binary_search_by(|(k, _)| k.cmp(key))
}

impl<K: Ord, V> L1Map<K, V> {
    #[inline]
    fn get(&self, key: &K) -> Option<&V> {
        match self {
            Self::Small(rows) => rows.get(search(rows, key).ok()?).map(|(_, v)| v),
            Self::Large(rows) => rows.get(key),
        }
    }
}

#[derive(Clone, Copy, Default)]
pub struct Balance { pub amount: u64, pub lockup: Option<JailingTime> }
#[derive(Clone, Copy)]
pub struct JailingTime { pub date: std::num::NonZeroI32, pub seconds: u32, pub nanos: u32 }
#[derive(Clone, Copy, Default)]
pub struct Pending { pub wei: u64, pub count: u64 }

#[repr(C)]
pub struct State {
    pub head: [u64; 30],
    pub delegations: Delegations,
    pub mid: [u64; 35],
    pub balances: L1Map<Address, Balance>,
    pub queue: [u64; 4],
    pub pending: L1Map<Address, Pending>,
}

pub struct Summary { pub delegated: u64, pub undelegated: u64, pub total_pending_withdrawal: u64, pub n_pending_withdrawals: u64 }

impl State {
    fn pending_of(&self, user: &Address) -> Pending { self.pending.get(user).copied().unwrap_or_default() }
    fn available(&self, user: &Address) -> u64 {
        let balance = self.balances.get(user).map_or(0, |b| b.amount);
        let pending = self.pending.get(user).map_or(0, |p| p.wei);
        balance.saturating_sub(pending)
    }
}

#[unsafe(no_mangle)]
pub fn delegator_summary(state: &State, user: &Address) -> Summary {
    let p = state.pending_of(user);
    let undelegated = state.available(user);
    Summary { delegated: delegated_wei(&state.delegations, user), undelegated, total_pending_withdrawal: p.wei, n_pending_withdrawals: p.count }
}
