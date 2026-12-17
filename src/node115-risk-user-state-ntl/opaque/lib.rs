//! Call boundary for the node #115 user-state notional reader
//! reconstruction: the layout types shared with the placeholders, and the
//! placeholders themselves.
//!
//! The function bodies here are placeholders, not reconstructions. They exist
//! so that the reconstructed caller emits calls through the GOT, as node #115
//! does for callees that live outside the caller's codegen unit.
#![forbid(unsafe_code)]

use core::hint::black_box;
use std::collections::{BTreeMap, VecDeque};

/// Two-representation ordered map observed throughout node #115: a ring of
/// sorted pairs, or a B-tree selected by the `i64::MIN` capacity niche.
pub enum SmallMap<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

/// 64-byte per-asset position record, treated as plain words here.
#[derive(Copy, Clone)]
#[repr(C)]
pub struct Position(pub [u64; 8]);

/// 120-byte per-user clearinghouse state; the position map leads.
#[repr(C)]
pub struct UserState {
    pub positions: SmallMap<usize, Position>,
    pub rest: [u64; 11],
}

/// 96-byte per-asset row; only the signed factor at `+0x20` is read.
#[repr(C)]
pub struct AssetRow {
    pub f00: [u64; 4],
    pub factor: i64,
    pub f28: [u64; 7],
}

/// Owner of the rows; opaque here.
pub struct Owner(pub u8);

/// Stand-in for the caller-located invariant reporter reached through GOT
/// slot `0x64e4ea8` in node #115.
#[inline(never)]
#[track_caller]
pub fn report_invariant(kind: u32) {
    black_box((kind, core::panic::Location::caller()));
}

/// 32-byte result of the per-user summary reached through GOT slot
/// `0x64e6d20`. Only the first two words are read by the reconstruction.
#[repr(C)]
pub struct UserSummary {
    pub ntl: i64,
    pub debit: u64,
    pub rest: [u64; 2],
}

/// Stand-in for the per-user summary routine (GOT slot `0x64e6d20`).
#[inline(never)]
pub fn user_summary(
    state: &UserState,
    flag: bool,
    mode: u8,
    option: u8,
    rows: &Vec<AssetRow>,
    owner: &Owner,
) -> UserSummary {
    black_box((state, flag, mode, option, rows, owner));
    black_box(UserSummary { ntl: 0, debit: 0, rest: [0; 2] })
}

/// 40-byte payload of the per-position summary: signed notional first,
/// unsigned debit last.
#[repr(C)]
pub struct PositionValues {
    pub ntl: i64,
    pub mid: [u64; 3],
    pub debit: u64,
}

/// Result of the per-position summary reached through GOT slot `0x64e95d8`:
/// a one-byte tag at `+0`, payload at `+8`.
pub enum PositionSummary {
    Absent,
    Present(PositionValues),
}

/// Stand-in for the per-position summary routine (GOT slot `0x64e95d8`).
#[inline(never)]
pub fn position_summary(mut position: Position, factor: i64, mode: u8, option: u8, owner: &Owner) -> PositionSummary {
    // The by-value record is treated as writable: rustc otherwise proves the
    // parameter read-only and callers pass the map slot without the 64-byte
    // copy that node #115 makes.
    black_box((&mut position, factor, mode, option, owner));
    black_box(PositionSummary::Absent)
}
