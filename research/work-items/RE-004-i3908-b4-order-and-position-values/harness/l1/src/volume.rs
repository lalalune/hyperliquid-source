#![forbid(unsafe_code)]
//! Per-user running totals.

use std::hint::black_box;

use indexmap::IndexMap;

use crate::qty::Qty;

pub type User = [u8; 20];

#[repr(C)]
pub struct Totals {
    pub users: IndexMap<User, Qty>,
}

/// Target `0x433d6f0` (339 B).
#[inline(never)]
pub fn add_total_433d6f0(totals: &mut Totals, user: User, amount: Qty) {
    *totals.users.entry(user).or_default() += amount;
}

#[inline(never)]
pub fn other_get(totals: &Totals, user: &User) -> Option<Qty> {
    totals.users.get(user).copied()
}

#[inline(never)]
pub fn other_get_mut(totals: &mut Totals, user: &User) {
    if let Some(total) = totals.users.get_mut(user) {
        total.0 = 0;
    }
}

#[inline(never)]
pub fn other_contains(totals: &Totals, user: &User) -> bool {
    totals.users.contains_key(user)
}

#[inline(never)]
pub fn other_insert(totals: &mut Totals, user: User, amount: Qty) {
    totals.users.insert(user, amount);
}

#[inline(never)]
pub fn sub_total(totals: &mut Totals, user: User, amount: u64) {
    let indexmap::map::Entry::Occupied(mut e) = totals.users.entry(user) else { return };
    let Some(r) = e.get().0.checked_sub(amount) else { return };
    if r == 0 { e.swap_remove(); } else { e.get_mut().0 = r; }
}

#[inline(never)]
pub fn anchor() {
    black_box(sub_total as fn(&mut Totals, User, u64));
    black_box(add_total_433d6f0 as fn(&mut Totals, User, Qty));
    black_box(other_get as fn(&Totals, &User) -> Option<Qty>);
    black_box(other_get_mut as fn(&mut Totals, &User));
    black_box(other_contains as fn(&Totals, &User) -> bool);
    black_box(other_insert as fn(&mut Totals, User, Qty));
}
