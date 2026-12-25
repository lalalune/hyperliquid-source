//! The part of the exchange state that the wrappers use. `GAP` is the space that differs between the two state layouts.
use base::{Account, PeriodCounter, Time, User};
use l1err::L1Error;
use lookup::Dex;
use std::hint::black_box;
use std::num::NonZeroU64;

pub struct Accounts(u64);
impl Accounts {
    #[inline(never)]
    pub fn get(&self, user: &User) -> Option<&Account> {
        black_box((self, user));
        black_box(None)
    }
}
#[repr(C)]
pub struct Counter { pub first: PeriodCounter, pub second: PeriodCounter, pub admitted: u64, pub finished: u64 }
pub struct Counters(u64);
pub struct Entry([u64; 8]);
impl Counters {
    #[inline(never)]
    pub fn entry(&mut self, user: User) -> Entry {
        black_box(self);
        let word = u64::from_le_bytes([user[0], user[3], user[7], user[9], user[12], user[15], user[18], user[19]]);
        black_box(Entry([word; 8]))
    }
}
impl Entry {
    #[inline(never)]
    pub fn or_default<'a>(self) -> &'a mut Counter {
        black_box(&self);
        black_box(Box::leak(Box::new(Counter { first: PeriodCounter { count: 0, last: Time([0; 3]) }, second: PeriodCounter { count: 0, last: Time([0; 3]) }, admitted: 0, finished: 0 })))
    }
}
#[derive(Clone, Copy)]
#[repr(C)]
pub struct Limits { pub p1: NonZeroU64, pub l1: u64, pub p2: NonZeroU64, pub l2: u64 }

#[repr(C)]
pub struct State<const GAP: usize> {
    _p0: [u8; 0x60],
    pub now: Time,
    _p1: [u8; 0x728 - 0x6c],
    pub limits: Limits,
    _p2: [u8; 0x7b8 - 0x748],
    /// Read as plain bytes: the node tests bit 0.
    pub allow_c4: u8,
    pub allow_all: u8,
    _p3: [u8; 6],
    _gap: [u8; GAP],
    pub dexs: Vec<Dex>,
    _p4: [u8; 0x968 - 0x7d8],
    pub accounts: Accounts,
    _p5: [u8; 0x9b0 - 0x970],
    pub counters: Counters,
    _p6: [u8; 0xaa8 - 0x9b8],
    pub limited: u64,
    _p7: [u8; 0x42af - 0xab0],
    pub dex_mode: bool,
}
const _: () = {
    use std::mem::offset_of as at;
    assert!(at!(State<0>, limits) == 0x728 && at!(State<0>, dexs) == 0x7c0 && at!(State<0>, accounts) == 0x968);
    assert!(at!(State<0>, counters) == 0x9b0 && at!(State<0>, limited) == 0xaa8 && at!(State<0>, dex_mode) == 0x42af);
    assert!(at!(State<0xb70>, dexs) == 0x1330 && at!(State<0xb70>, accounts) == 0x14d8 && at!(State<0xb70>, dex_mode) == 0x4e1f);
};

#[derive(Clone, Copy)]
pub enum Place { Spot, Perp(usize) }
pub enum Kind { A, B(Option<(u64, u64)>), C }

impl<const GAP: usize> State<GAP> {
    /// 0x5588d90
    #[inline(never)]
    pub fn prepare(&mut self, user: &User, token: u64, at: Place, kind: &Kind, all: bool) {
        black_box((&mut *self, user, token, at, kind, all));
    }
    /// 0x5588670
    #[inline(never)]
    pub fn refresh(&mut self, user: &User, token: u64, at: Place) {
        black_box((&mut *self, user, token, at));
    }
    /// 0x5580d10
    #[inline(never)]
    pub fn update(&mut self, user: &User, token: u64, from: Place, to: Place, amount: Option<u64>) -> Result<User, L1Error> {
        black_box((&mut *self, user, token, from, to, amount));
        black_box(Err(L1Error::NoDex))
    }
}
