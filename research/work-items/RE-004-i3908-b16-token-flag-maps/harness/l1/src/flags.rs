#![forbid(unsafe_code)]
//! Replacing a map of token flags.

use std::hint::black_box;

use crate::err::L1Err;
use crate::flagmap::{Flag, Flags};
use crate::meta::SpotMeta;

#[repr(C)]
pub struct FlagStore(pub [u64; 16]);

impl FlagStore {
    /// Boundary for the GOT slot `0x64e6af8` (body not modelled).
    #[inline(never)]
    pub fn replace(flags: Flags, store: &mut FlagStore) {
        black_box((&flags as *const Flags as usize, &mut store.0));
    }
}

#[repr(C)]
pub struct State {
    pub pad00: [u64; 18], // +0x000
    pub meta: SpotMeta,   // +0x090
    pub padc0: [u64; 95], // +0x0c0
    pub store: FlagStore, // +0x3b8
}

impl State {
    /// Boundary for `0x54c64a0` (body not modelled).
    #[inline(never)]
    pub(crate) fn refresh_a(&mut self) {
        black_box(&mut self.pad00);
    }

    /// Boundary for `0x54c5f30` (body not modelled).
    #[inline(never)]
    pub(crate) fn refresh_b(&mut self) {
        black_box(&mut self.padc0);
    }
}

/// Target `0x54c8710` (618 B).
#[inline(never)]
pub fn set_flags_54c8710(state: &mut State, flags: Flags) -> Result<(), L1Err> {
    for (&token, &flag) in flags.iter() {
        if flag == Flag::On && !state.has_base_pair(token) {
            return Err(L1Err::UnknownTokenId);
        }
    }
    FlagStore::replace(flags, &mut state.store);
    state.refresh_a();
    Ok(())
}

/// Target `0x54c8980` (618 B).
#[inline(never)]
pub fn set_flags_54c8980(state: &mut State, flags: Flags) -> Result<(), L1Err> {
    for (&token, &flag) in flags.iter() {
        if flag == Flag::On && !state.has_base_pair(token) {
            return Err(L1Err::UnknownTokenId);
        }
    }
    FlagStore::replace(flags, &mut state.store);
    state.refresh_b();
    Ok(())
}

#[inline(never)]
pub fn anchor() {
    black_box(FlagStore::replace as fn(Flags, &mut FlagStore));
    black_box(set_flags_54c8710 as fn(&mut State, Flags) -> Result<(), L1Err>);
    black_box(set_flags_54c8980 as fn(&mut State, Flags) -> Result<(), L1Err>);
}
