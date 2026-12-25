//! Callees outside this comparison. They only keep the call boundary.
use crate::types::*;
use std::{hint::black_box as b, num::NonZeroU64, sync::LazyLock};

unsafe extern "Rust" {
    pub static DEFAULT: LazyLock<Account>;
    pub fn record(c: &mut PeriodCounter, now: &Time, period: NonZeroU64, limit: u64) -> bool;
}
impl Accounts {
    #[inline(never)]
    pub fn get(&self, u: &User) -> Option<&Account> {
        b((self, u));
        b(Some(unsafe { &*(self as *const Self).cast() }))
    }
}
impl Counters {
    #[inline(never)]
    pub fn entry(&mut self, u: User) -> Entry {
        b((self, u));
        b(Entry([0; 6]))
    }
}
impl Entry {
    #[inline(never)]
    pub fn or_default<'a>(self) -> &'a mut Counter {
        b(&self);
        b(unsafe { &mut *(self.0[0] as *mut Counter) })
    }
}
#[inline(never)]
pub fn begin(s: &mut State, u: &User, a: u64, flag: bool, c: u64, z: &mut Option<(u64, u64)>, last: bool) {
    b((s, u, a, flag, c, z, last));
}
#[inline(never)]
pub fn end(s: &mut State, u: &User, a: u64, flag: bool, c: u64) {
    b((s, u, a, flag, c));
}
#[inline(never)]
pub fn deposit_inner(u: &User, v: &Deposit, s: &mut State) -> Reply {
    b((u, v, s));
    b(Ok(Resp([0; 6])))
}
