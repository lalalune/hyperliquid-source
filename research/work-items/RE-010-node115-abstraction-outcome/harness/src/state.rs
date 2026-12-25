//! The exchange state with the fields that the wrapper reads.
use crate::locus::*;
use std::hint::black_box;

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Switch { Off, On }
#[repr(C)]
pub struct Exchange { pub locus: Locus, pub p4: [u8; 0x42af - 0xab0], pub dex_abstraction: Switch }
/// Where an action takes its collateral from.
#[derive(Clone, Copy)]
pub enum Asset { Dex(usize), Token(u64) }
impl Asset {
    #[inline]
    pub fn place(self) -> Place { match self { Asset::Dex(dex) => Place::Perp(dex), Asset::Token(_) => Place::Spot } }
    #[inline]
    pub fn dex(self) -> Option<usize> { match self { Asset::Dex(dex) => Some(dex), Asset::Token(_) => None } }
}
/// Stand-in for the action: only a reference to it is passed.
pub struct VaultTransfer(pub [u64; 6]);


pub fn weight() { let x = 1u8; fill1000!(x); fill1000!(x); }
