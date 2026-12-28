//! Shared types and map keepers for node #115 BOLE access check (`0x451d1c0`).
#![forbid(unsafe_code)]

pub mod l1_map;

use l1_map::L1Map;
use std::collections::{BTreeMap, VecDeque};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Error {
    E0, E1, E2, E3, E4, E5, E6, E7, E8, E9, E10, E11, E12,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Kind {
    Plain,
    Special,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Units(pub u64);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Op {
    Borrow,
    Supply(Units),
    Repay(Units),
    Withdraw,
}

/// Two-state enable flag at Exchange `+0x7bc` (`State +0x14c`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Enabled {
    Off = 0,
    On = 1,
}

/// Reserve row (`0xb0` bytes; liquidity word read at `+0x48`).
#[repr(C)]
#[derive(Clone)]
pub struct Reserve {
    pub pad0: [u64; 9],
    pub liquidity_48: u64,
    pub pad1: [u64; 12],
}

/// Exchange BOLE slice rooted at `R8 = Exchange + 0x670`.
#[repr(C)]
pub struct State {
    pub pad0: [u64; 11],
    pub reserves: L1Map<u64, Reserve>,
    pub pad1: [u8; 0x14a - 0x78],
    pub block_borrow: bool,
    pub require_supply_liquidity: bool,
    pub enabled: Enabled,
    pub block_borrow_and_withdraw: bool,
}

impl State {
    pub fn reserve(&self, token: u64) -> Option<&Reserve> {
        self.reserves.get(&token)
    }
}

const _: () = {
    assert!(std::mem::size_of::<Reserve>() == 0xb0);
    assert!(std::mem::offset_of!(Reserve, liquidity_48) == 0x48);
    assert!(std::mem::size_of::<(u64, Reserve)>() == 0xb8);
    assert!(std::mem::offset_of!(State, reserves) == 0x58);
    assert!(std::mem::offset_of!(State, block_borrow) == 0x14a);
    assert!(std::mem::offset_of!(State, require_supply_liquidity) == 0x14b);
    assert!(std::mem::offset_of!(State, enabled) == 0x14c);
    assert!(std::mem::offset_of!(State, block_borrow_and_withdraw) == 0x14d);
};

/// Keepers so `BTreeMap::search_tree` and `VecDeque::binary_search_by` remain shared callees.
#[inline(never)]
pub fn keep_insert(m: &mut BTreeMap<u64, Reserve>, k: u64, v: Reserve) -> Option<Reserve> {
    m.insert(k, v)
}

#[inline(never)]
pub fn keep_remove(m: &mut BTreeMap<u64, Reserve>, k: u64) -> Option<Reserve> {
    m.remove(&k)
}

#[inline(never)]
pub fn keep_get_mut(m: &mut BTreeMap<u64, Reserve>, k: u64) -> Option<&mut Reserve> {
    m.get_mut(&k)
}

#[inline(never)]
pub fn keep_search(d: &VecDeque<(u64, Reserve)>, k: u64) -> Result<usize, usize> {
    d.binary_search_by(|(x, _)| x.cmp(&k))
}
