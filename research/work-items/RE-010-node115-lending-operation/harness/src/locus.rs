//! The part of the state at offset 0 that the wrapper touches. Its methods are the wrapper's callees; except for
//! `give_back` their bodies are not modelled, only their signatures and that they drop errors of `update`.
use crate::reserves::Reserves;
use base_l1::l1_map::L1Map;
use base_l1::period::{Limit, PeriodCounter, Time};
use base_l1::{Dexs, L1Err, User};
use indexmap::IndexMap;
use std::hint::black_box;

/// A flag that is tested by its lowest bit.
pub struct Flag(pub u8);
/// `UserState.a` at +0x3c of the row.
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Class { Default, Disabled, Zero, UnifiedAccount, PortfolioMargin }
#[repr(C)]
pub struct Row { pub a: [u8; 0x3c], pub class: Class }
/// Lending: reserves at +0x6c8 (value 176 bytes), rate counters, spot accounts at +0xa18 (value 0xb8 bytes, flag in the last byte).
pub struct Rates { pub a: [u64; 4], pub counter: PeriodCounter }
impl Default for Rates { fn default() -> Self { Rates { a: [0; 4], counter: Default::default() } } }
#[repr(C)] pub struct SpotAccount { pub a: [u64; 22], pub b: [u8; 7], pub flag: bool }
#[repr(C)]
pub struct Locus { pub p0: [u64; 11], pub depth: u64, pub time: Time, pub q0: [u8; 0x6c8 - 0x6c], pub reserves: Reserves, pub q1: [u64; 2], pub rates: L1Map<User, Rates>, pub q2: [u64; 6], pub limit: Limit, pub user_limit: Limit, pub all: PeriodCounter, pub q3: [u64; 6], pub f7b8: Flag, pub f7b9: Flag, pub p1: [u8; 6], pub dexs: Dexs, pub p2: [u64; (0x9b0 - 0x7d8) / 8], pub usage: IndexMap<User, Usage>, pub p3: [u64; 4], pub accounts: L1Map<User, SpotAccount>, pub p4: [u64; (0xaa8 - 0xa38) / 8], pub actions: u64 }
const _: () = { use std::mem::offset_of; assert!(offset_of!(Locus, reserves) == 0x6c8 && offset_of!(Locus, rates) == 0x6f8 && offset_of!(Locus, limit) == 0x748 && offset_of!(Locus, all) == 0x768 && offset_of!(Locus, f7b8) == 0x7b8 && offset_of!(Locus, usage) == 0x9b0 && offset_of!(Locus, accounts) == 0xa18 && offset_of!(Locus, actions) == 0xaa8); };
/// One counting period; the default time is 1970-01-01 of chrono (date word 0xf6401a).
#[derive(Clone, Copy)]
#[repr(C)]
pub struct Period { pub count: u64, pub date: u64, pub time: u64 }
impl Default for Period { fn default() -> Self { Period { count: 0, date: 0xf6401a, time: 0 } } }
/// Value of the table at +0x9b0 (200 bytes); only the counter at +0x30 is used here.
#[derive(Default)]
#[repr(C)]
pub struct Usage { pub a: Period, pub b: Period, pub actions: u64, pub z: [u64; 18] }
#[derive(Clone, Copy)]
pub enum Place { Spot, Perp(usize) }
/// 0x2a84990 decodes the tag as `tag - 2` with 0 and 1 meaning the middle variant.
pub enum Kind { A, B(Option<(u64, u64)>), C }

impl Locus {
    /// Two rate counters, one per account and one for all.
    pub fn admit(&mut self, user: User, now: Time) -> bool { self.rates.entry(user).or_default().counter.record(&now, self.user_limit) && self.all.record(&now, self.limit) }
    /// 0x2a8a770
    #[inline(never)]
    pub fn row(&self, user: User) -> &Row { if black_box(false) { panic!() } black_box(&user); black_box(unsafe { &*(self as *const Self as *const Row) }) }
    /// 0x2a88af0
    #[inline(never)]
    pub fn prepare(&mut self, user: &User, token: u64, at: Place, kind: &Kind, all: bool) {
        if black_box(false) { panic!() }
        black_box((&mut *self, *user, token, at, kind, all));
        if let Err(e) = self.update(user, token, Place::Spot, at, None) { drop(e); }
    }
    /// 0x2a88380
    #[inline(never)]
    #[track_caller]
    pub fn refresh(&mut self, user: &User, token: u64, at: Place) {
        if black_box(false) { panic!() }
        black_box((&mut *self, user, token, at, std::panic::Location::caller()));
        if let Err(e) = self.update(user, token, at, Place::Spot, Some(1)) { drop(e); }
        if let Err(e) = self.update(user, token, Place::Spot, at, Some(2)) { drop(e); }
    }
    /// 0x2a83ef0: moves collateral of a user between two places.
    #[inline(never)]
    pub fn update(&mut self, user: &User, token: u64, from: Place, to: Place, n: Option<u64>) -> Result<User, L1Err> {
        if black_box(false) { panic!() }
        black_box((&mut *self, *user, token, from, to, n));
        self.usage.entry(*user).or_default().z[1] = token;
        black_box(Err(L1Err::NoDex))
    }
    /// 0x2a882a0: a move whose error is dropped.
    #[inline(never)]
    #[track_caller]
    pub fn moved(&mut self, user: &User, token: u64, from: Place, to: Place, n: Option<u64>) -> Option<u64> { black_box(std::panic::Location::caller()); if let Err(e) = self.update(user, token, from, to, n) { drop(e); return None; } black_box(Some(1)) }
}
pub fn weight() { let x = 1u8; fill1000!(x); fill1000!(x); }
