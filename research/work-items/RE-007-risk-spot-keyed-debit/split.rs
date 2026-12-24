// SPDX-License-Identifier: MIT
// Adapted from RE-007-risk-spot-debit/split.rs for the hash dispatch at 0x22e6390.
//! RE-007 #3916. Node 115 spot debit. Map adapters are opaque.
#![allow(dead_code)]
type User = [u8; 20];
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Balance {
    total: u64,
    hold: u64,
    extra: u64,
}
impl Balance {
    /// Taken by value: the target reads both words without a noundef fact,
    /// which keeps the capped sum and its overflow as two separate tests.
    #[inline(always)]
    fn payable(self, requested: u64) -> u64 {
        if self
            .hold
            .checked_add(requested)
            .filter(|v| *v <= self.total)
            .is_some()
        {
            return requested;
        }
        sub(self.total, self.hold)
    }
}
#[repr(C)]
pub struct Ledger {
    header: [u64; 2],
    meta: [u64; 108],
    #[cfg(test)]
    users: [u64; 56],
    #[cfg(not(test))]
    users: Users,
    pool: [u64; 12],
    tracker: super::Tracker,
}
#[repr(C)]
pub struct Share {
    tag: bool,
    id: User,
}
#[repr(C)]
pub struct Fee {
    part: i64,
    other: i64,
}
#[repr(C)]
struct Recipient {
    present: u32,
    pad: u32,
    id: User,
    amount: u64,
}
#[cfg(test)]
type Users = [u64; 56];
#[cfg(not(test))]
#[repr(C)]
struct Users {
    core: [u64; 7],
    random: std::hash::RandomState,
    tail: [u64; 47],
}
type Slot = [u64; 6];
#[cfg(not(test))]
unsafe extern "Rust" {
    fn report(kind: u32, loc: &'static std::panic::Location<'static>);
    fn payout(meta: &[u64; 108], token: usize, amount: u64) -> Recipient;
}
#[cfg(not(test))]
mod maps {
    use super::*;
    unsafe extern "Rust" {
        pub(super) fn lookup(users: &mut Users, hash: u64, key: User) -> Slot;
        pub(super) fn default_user(entry: Slot) -> *mut u64;
        pub(super) fn token_entry(map: *mut u64, token: usize) -> Slot;
        pub(super) fn default_balance(entry: Slot) -> *mut Balance;
        pub(super) fn pool_entry(map: &mut [u64; 12], token: usize) -> Slot;
        pub(super) fn default_pool(entry: Slot) -> *mut u64;
    }
}
#[inline(always)]
fn sub(a: u64, b: u64) -> u64 {
    match a.checked_sub(b) {
        Some(n) => n,
        None => {
            unsafe { report(0, std::panic::Location::caller()) };
            0
        }
    }
}
#[inline(always)]
fn add(a: u64, b: u64) -> u64 {
    match a.checked_add(b) {
        Some(n) => n,
        None => {
            unsafe { report(0, std::panic::Location::caller()) };
            a.saturating_add(b)
        }
    }
}
#[inline(always)]
unsafe fn balance<'a>(users: &'a mut Users, user: &User, token: usize) -> &'a mut Balance {
    // The ledger owner guarantees validity for the duration of the borrow.
    &mut *default_balance(token_entry(default_user(lookup(users, *user)), token))
}
#[inline(always)]
unsafe fn credit(l: &mut Ledger, key: &User, copy: User, token: usize, amt: u64) {
    let b = balance(&mut l.users, key, token);
    super::track(&mut l.tracker, copy, token as u64);
    b.total = add(b.total, amt);
}
/// The first credit. A zero, negative or unaddressed share pays nothing.
#[inline(always)]
unsafe fn share_credit(l: &mut Ledger, t: usize, paid: u64, share: &Share, f: &Fee) -> u64 {
    if f.part == 0 || (f.part | f.other) < 0 || !share.tag {
        return 0;
    }
    let first;
    credit(l, &share.id, share.id, t, {
        first = (f.part.max(0) as u64).min(paid);
        first
    });
    first
}
#[unsafe(no_mangle)]
/// # Safety
/// The external Rust entry functions must return valid, exclusive pointers
/// into the borrowed ledger, independent of its tracker. Only fixture
/// implementations are linked here. No target addresses are called.
pub unsafe fn split(l: &mut Ledger, user: &User, t: usize, requested: u64, share: &Share, f: &Fee) {
    let b = balance(&mut l.users, user, t);
    let paid = b.payable(requested);
    b.hold = add(b.hold, paid);
    b.total = b.total.checked_sub(paid).unwrap();
    b.hold = sub(b.hold, paid);
    let first = share_credit(l, t, paid, share, f);
    let mut rest = sub(paid, first);
    let r = payout(&l.meta, t, rest);
    if r.present == 1 {
        credit(l, &r.id, r.id, t, r.amount);
        rest = sub(rest, r.amount);
    }
    let dest = &mut *default_pool(pool_entry(&mut l.pool, t));
    *dest = add(*dest, rest);
}
#[cfg(test)]
unsafe fn lookup(users: &mut [u64; 56], key: User) -> Slot {
    maps::lookup(users, &key)
}
#[cfg(not(test))]
#[inline(always)]
/// The key arrives by value, so its copy precedes the hash of the caller's bytes.
unsafe fn lookup(users: &mut Users, key: User) -> Slot {
    let h = hash(&users.random, &key);
    find(users, h, key)
}
#[cfg(not(test))]
#[inline(never)]
fn hash(random: &std::hash::RandomState, key: &User) -> u64 {
    use std::hash::{BuildHasher, Hasher};
    let mut state = random.build_hasher();
    state.write(key);
    state.finish()
}
#[cfg(not(test))]
#[inline(never)]
unsafe fn find(users: &mut Users, h: u64, key: User) -> Slot {
    maps::lookup(users, h, key)
}
#[inline(never)]
unsafe fn default_user(entry: Slot) -> *mut u64 {
    maps::default_user(entry)
}
#[inline(never)]
unsafe fn token_entry(map: *mut u64, token: usize) -> Slot {
    maps::token_entry(map, token)
}
#[inline(never)]
unsafe fn default_balance(entry: Slot) -> *mut Balance {
    maps::default_balance(entry)
}
#[inline(never)]
unsafe fn pool_entry(map: &mut [u64; 12], token: usize) -> Slot {
    maps::pool_entry(map, token)
}
#[inline(never)]
unsafe fn default_pool(entry: Slot) -> *mut u64 {
    maps::default_pool(entry)
}


#[cfg(test)]
include!("fixtures.rs");

#[cfg(not(test))]
#[unsafe(no_mangle)]
// Keep the writer shared so LLVM retains the length argument.
pub fn hash_slice(random: &std::hash::RandomState, data: &[u8]) -> u64 {
    use std::hash::{BuildHasher, Hasher};
    let mut state = random.build_hasher();
    state.write(data);
    state.finish()
}
