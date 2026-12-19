#![forbid(unsafe_code)]
//! Burn the balance held by the all-`0xee` address.

use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;

use indexmap::IndexMap;

use crate::ledger::{spend, Ledger, User};
use crate::qtys::Amount;

/// Sorted map kept in a deque while small and in a B-tree afterwards.
pub enum SmallMap {
    Deque(VecDeque<(usize, [u64; 3])>),
    Tree(BTreeMap<usize, [u64; 3]>),
}

impl Default for SmallMap {
    fn default() -> Self {
        Self::Deque(VecDeque::new())
    }
}

/// Boundary for `0x45584b0`: binary search of the sorted deque.
#[inline(never)]
pub(crate) fn search(entries: &VecDeque<(usize, [u64; 3])>, key: &usize) -> Result<usize, usize> {
    entries.binary_search_by(|entry| entry.0.cmp(key))
}

/// Per-user row (80 B).
#[derive(Default)]
#[repr(C)]
pub struct Balances {
    pub by_token: SmallMap,
    pub second: SmallMap,
    pub words: [u64; 2],
}

impl SmallMap {
    pub fn get(&self, key: usize) -> Option<&[u64; 3]> {
        match self {
            Self::Tree(tree) => tree.get(&key),
            Self::Deque(entries) => match search(entries, &key) {
                Ok(index) => entries.get(index).map(|entry| &entry.1),
                Err(_) => None,
            },
        }
    }
}

/// Stand-in for the keyed totals map whose entry helpers are `0x3cd0da0` and
/// `0x3f14f20` (bodies not modelled).
#[repr(C)]
pub struct TotalsMap {
    pub words: [u64; 4],
    pub value: Amount,
}

pub enum TotalsEntry<'a> {
    Vacant(&'a mut TotalsMap, [usize; 3]),
    Occupied(&'a mut TotalsMap, [usize; 3]),
}

impl TotalsMap {
    #[inline(never)]
    pub(crate) fn entry(&mut self, key: usize) -> TotalsEntry<'_> {
        if black_box(key) == 0 {
            TotalsEntry::Vacant(self, black_box([key; 3]))
        } else {
            TotalsEntry::Occupied(self, black_box([key; 3]))
        }
    }
}

impl<'a> TotalsEntry<'a> {
    #[inline(never)]
    pub(crate) fn or_default(mut self) -> &'a mut Amount {
        black_box(&mut self);
        match self {
            Self::Vacant(map, _) | Self::Occupied(map, _) => &mut map.value,
        }
    }
}

const SYSTEM: User = [0xee; 20];

/// Target `0x3bfc100` (632 B).
#[inline(never)]
pub fn burn_3bfc100(ledger: &mut Ledger, token: usize, c: u64) {
    let balances = ledger.balances.entry(SYSTEM).or_default();
    let Some(&[amount, ..]) = balances.by_token.get(token) else { return };
    if amount == 0 {
        return;
    }
    if spend(ledger, SYSTEM, token, amount, c) {
        *ledger.burnt.entry(token).or_default() += Amount(amount);
    }
}

#[inline(never)]
pub fn other_get(ledger: &Ledger, user: &User) -> bool {
    ledger.balances.contains_key(user)
}

#[inline(never)]
pub fn other_entry(ledger: &mut Ledger, user: User, token: usize) {
    ledger.balances.entry(user).or_default().second = SmallMap::Tree(BTreeMap::new());
    *ledger.burnt.entry(token).or_default() = Amount(1);
}

#[inline(never)]
pub fn other_balances(map: &mut IndexMap<User, Balances>, user: User) -> bool {
    map.entry(user).or_default().by_token.get(1).is_some()
}

#[inline(never)]
pub fn anchor() {
    black_box(burn_3bfc100 as fn(&mut Ledger, usize, u64));
    black_box(other_get as fn(&Ledger, &User) -> bool);
    black_box(other_entry as fn(&mut Ledger, User, usize));
    black_box(other_balances as fn(&mut IndexMap<User, Balances>, User) -> bool);
}
