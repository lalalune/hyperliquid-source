//! The exchange state with the fields that the wrapper reads.
use crate::locus::*;
use base_l1::{L1Err, User};
use std::hint::black_box;

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Switch { Off, On }
#[repr(C)]
pub struct Exchange { pub locus: Locus, pub p2: [u8; 0x42af - 0x7d8], pub dex_abstraction: Switch }
/// Where an action takes its collateral from.
#[derive(Clone, Copy)]
pub enum Asset { Dex(usize), Token(u64) }
impl Asset {
    #[inline]
    pub fn place(self) -> Place { match self { Asset::Dex(dex) => Place::Perp(dex), Asset::Token(_) => Place::Spot } }
    #[inline]
    pub fn dex(self) -> Option<usize> { match self { Asset::Dex(dex) => Some(dex), Asset::Token(_) => None } }
}
/// Stand-ins for the two actions: only references to them are passed.
pub struct VaultTransfer(pub [u64; 6]);
pub struct Withdraw3(pub [u64; 7]);

/// 0x239e390, not modelled.
#[inline(never)]
pub fn check_rate(user: User, s: &mut Exchange) -> Result<(), L1Err> { if black_box(false) { panic!() } black_box((&user, s)); black_box(Ok(())) }
pub fn weight() { let x = 1u8; fill1000!(x); fill1000!(x); }
