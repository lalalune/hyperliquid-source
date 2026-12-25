//! The part of the state at offset 0 that the wrapper touches. Its methods are the wrapper's callees; except for
//! `give_back` their bodies are not modelled, only their signatures and that they drop errors of `update`.
use base_l1::{Dexs, L1Err, User};
use std::hint::black_box;

/// A flag that is tested by its lowest bit.
pub struct Flag(pub u8);
/// `UserState.a` at +0x3c of the row.
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Class { Default, Disabled, Zero, UnifiedAccount, PortfolioMargin }
#[repr(C)]
pub struct Row { pub a: [u8; 0x3c], pub class: Class }
#[repr(C)]
pub struct Locus { pub p0: [u64; 0x7b8 / 8], pub f7b8: Flag, pub f7b9: Flag, pub p1: [u8; 6], pub dexs: Dexs }
#[derive(Clone, Copy)]
pub enum Place { Spot, Perp(usize) }
/// 0x2a84990 decodes the tag as `tag - 2` with 0 and 1 meaning the middle variant.
pub enum Kind { A, B(Option<(u64, u64)>), C }

impl Locus {
    /// 0x2a8a770
    #[inline(never)]
    pub fn row(&self, user: User) -> &Row { if black_box(false) { panic!() } black_box(&user); black_box(unsafe { &*(self as *const Self as *const Row) }) }
    /// 0x2a88af0
    #[inline(never)]
    pub fn prepare(&mut self, user: &User, token: u64, at: Place, kind: &Kind, all: bool) {
        if black_box(false) { panic!() }
        black_box((&mut *self, user, token, at, kind, all));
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
    pub fn update(&mut self, user: &User, token: u64, from: Place, to: Place, n: Option<u64>) -> Result<User, L1Err> { if black_box(false) { panic!() } black_box((&mut *self, user, token, from, to, n)); black_box(Err(L1Err::NoDex)) }
    /// What is left after the action goes back to spot; an error is dropped. Inlined into the wrapper from this unit.
    pub fn give_back(&mut self, user: &User, token: u64, at: Place) { if let Err(e) = self.update(user, token, at, Place::Spot, None) { drop(e); } }
}
pub fn weight() { let x = 1u8; fill1000!(x); fill1000!(x); }
