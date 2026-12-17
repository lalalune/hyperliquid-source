//! Independent Rust for two node #115 staking withdrawal functions:
//! the withdrawal request at 0x3c3bbd0 and the free balance at 0x3c3bf50.
//! Names are ours. `enqueue` and the two external functions are ABI contracts.
#![allow(dead_code)]

use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;
use std::num::NonZeroI32;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(transparent)]
pub struct Address([u8; 20]);

/// Sorted ring while small, B-tree once large.
pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

/// Stands for 0x4556850 and 0x4557ad0.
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

    #[inline]
    fn get_mut(&mut self, key: &K) -> Option<&mut V> {
        match self {
            Self::Small(rows) => {
                let at = search(rows, key).ok()?;
                rows.get_mut(at).map(|(_, v)| v)
            }
            Self::Large(rows) => rows.get_mut(key),
        }
    }
}

/// Calendar day, second of day and nanosecond; a zero day marks `None`.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Moment {
    day: NonZeroI32,
    time: TimeOfDay,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct TimeOfDay {
    seconds: u32,
    nanos: u32,
}

pub struct Account {
    wei: u64,
    locked_until: Option<Moment>,
}

pub struct Pending {
    wei: u64,
    count: u64,
}

#[repr(C)]
pub struct Queue {
    by_maturity: [u64; 4],
    pending: L1Map<Address, Pending>,
}

pub struct Delegations([u64; 39]);

#[repr(C)]
pub struct Staking {
    head: [u64; 30],
    delegations: Delegations,
    accounts: L1Map<Address, Account>,
    queue: Queue,
}

/// 112 bytes, 16-aligned. Discriminants are the observed status words.
#[repr(u16)]
pub enum UserError {
    Wide([u128; 6]) = 0,
    StakingLongTerm = 0x141,
    InsufficientBalance = 0x142,
    Last = 0x1a1,
}

unsafe extern "Rust" {
    /// Slot 0x64e7b50 -> 0x3c3bf50, which is `free_balance` below.
    safe fn free_balance_slot(state: &Staking, user: &Address, ignore_pending: bool) -> Option<u64>;
    /// Slot 0x64e7980 -> 0x4221a90.
    safe fn delegated_wei(delegations: &Delegations, user: Address) -> u64;
}

impl Queue {
    /// Contract for 0x36cb770.
    #[inline(never)]
    fn enqueue(&mut self, chain: u8, user: Address, wei: u64, balance: u64, now: &Moment) -> Result<(), UserError> {
        black_box((self, chain, user, wei, balance, now));
        black_box(Ok(()))
    }
}

#[unsafe(no_mangle)]
pub fn request_withdrawal(
    state: &mut Staking,
    chain: u8,
    user: Address,
    wei: u64,
    fee_total: u64,
    now: &Moment,
) -> Result<(), UserError> {
    if let Some(account) = state.accounts.get_mut(&user) {
        if account.locked_until.is_some_and(|until| *now < until) {
            return Err(UserError::StakingLongTerm);
        }
        account.locked_until = None;
    }
    if wei
        .checked_add(fee_total)
        .is_none_or(|total| total > free_balance_slot(state, &user, false).unwrap_or(0))
    {
        return Err(UserError::InsufficientBalance);
    }
    state.queue.enqueue(chain, user, wei, state.accounts.get(&user).map_or(0, |a| a.wei), now)
}

/// Liquid plus delegated stake, less pending withdrawals. `None` on overflow.
#[unsafe(no_mangle)]
pub fn free_balance(state: &Staking, user: &Address, ignore_pending: bool) -> Option<u64> {
    let liquid = state.accounts.get(user).map_or(0, |a| a.wei);
    let total = liquid.checked_add(delegated_wei(&state.delegations, *user))?;
    if ignore_pending {
        return Some(total);
    }
    Some(match state.queue.pending.get(user) {
        Some(pending) => total.saturating_sub(pending.wei),
        None => total,
    })
}

/// Second callers, so the contracts keep their general signatures.
#[unsafe(no_mangle)]
pub fn keep_contracts(
    queue: &mut Queue,
    user: &Address,
    now: &Moment,
    accounts: &VecDeque<(Address, Account)>,
    pending: &VecDeque<(Address, Pending)>,
) -> bool {
    queue.enqueue(1, *user, 2, 3, now).is_ok() && search(accounts, user).is_ok() && search(pending, user).is_ok()
}
