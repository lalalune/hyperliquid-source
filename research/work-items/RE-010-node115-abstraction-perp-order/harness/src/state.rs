//! The exchange state with the fields that the wrapper reads.
use crate::locus::*;
use base_l1::{L1Err, User};
use std::collections::{BTreeMap, VecDeque};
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
/// Order words (0x48 bytes) and the second part of an order (0x60 bytes: two vectors in one variant), owned by the closure.
#[derive(Clone, Copy)]
pub struct OrderWords(pub Option<u64>, pub [u64; 7]);
pub enum OrderExtra { Lists(Vec<[u64; 9]>, Option<Vec<[u64; 4]>>, [u64; 6]), Words([u64; 6]), Empty }
pub enum SmallMap { Small(VecDeque<[u64; 6]>), Large(BTreeMap<u64, Vec<u64>>) }
/// Result of an order in a perp book (0x58 bytes); only its size and that it is dropped are used.
#[repr(C)]
pub struct Placed { pub records: Vec<(String, [u64; 4])>, pub map: SmallMap, pub words: [u64; 4] }
/// Stand-in for the action: only a reference to it is passed.
pub struct VaultTransfer(pub [u64; 6]);

/// 0x239e390, not modelled.
#[inline(never)]
pub fn check_rate(user: User, s: &mut Exchange) -> Result<(), L1Err> { if black_box(false) { panic!() } black_box((&user, s)); black_box(Ok(())) }
pub fn weight() { let x = 1u8; fill1000!(x); fill1000!(x); }
