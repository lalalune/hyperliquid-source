#![forbid(unsafe_code)]
//! Default and per-asset leverage (`l1/src/perp_meta.rs`).

use std::hint::black_box;

use crate::smallmap::SmallMap;

/// Perp asset row (32 B).
#[repr(C)]
pub struct PerpInfo {
    pub name: String,        // +0x00
    pub table: u32,          // +0x18
    pub only_isolated: bool, // +0x1c
    pub sz_decimals: u8,     // +0x1d
    pub pad1e: [u8; 2],
}

#[repr(C)]
pub struct PerpMeta {
    pub infos: Vec<PerpInfo>, // +0x00
    pub pad18: [u64; 7],
    pub pdi: usize, // +0x50
    pub(crate) tiers: SmallMap<Tier>,
}

impl PerpMeta {
    pub fn info(&self, asset: usize) -> &PerpInfo {
        let (pdi, index) = (asset / 10_000, asset % 10_000);
        (if pdi == self.pdi { self.infos.get(index) } else { None }).unwrap()
    }
}

#[derive(Clone, Copy)]
pub enum Leverage {
    Cross(u32),
    Isolated(u32, u64),
}

/// Per-asset row (64 B).
#[derive(Clone, Copy)]
#[repr(C)]
pub struct AssetState {
    pub leverage: Leverage, // +0x00
    pub margin: i64,        // +0x10
    pub words: [u64; 4],    // +0x18
    pub table: u32,         // +0x38
}

#[repr(C)]
pub struct Tier {
    pub words: [u64; 3],
    pub max_leverage: u8, // +0x18
}

#[repr(C)]
pub struct Tiers<'a> {
    pub words: [u64; 2],
    pub(crate) by_ntl: &'a SmallMap<Tier>, // +0x10
    pub word18: u64,
}

/// Boundary for the GOT slot `0x64e6dc0` (body not modelled).
#[inline(never)]
pub fn tiers(meta: &PerpMeta, table: u32) -> Tiers<'_> {
    black_box(table);
    black_box(Tiers { words: [0; 2], by_ntl: &meta.tiers, word18: 0 })
}

/// Target `0x420adb0` (409 B).
#[inline(never)]
pub(crate) fn default_leverage_420adb0(asset: usize, meta: &PerpMeta) -> Leverage {
    let &PerpInfo { table, only_isolated, .. } = meta.info(asset);
    let value = tiers(meta, table).by_ntl.first().map_or(3, |tier| u32::from(tier.max_leverage.min(20)));
    if only_isolated {
        Leverage::Isolated(value, 0)
    } else {
        Leverage::Cross(value)
    }
}

/// Target `0x42051d0` (410 B).
#[inline(never)]
pub(crate) fn asset_state_42051d0(states: &SmallMap<AssetState>, asset: usize, meta: &PerpMeta) -> AssetState {
    if let Some(state) = states.get(asset) {
        return *state;
    }
    let mut state = AssetState { leverage: default_leverage_420adb0(asset, meta), margin: 0, words: [0; 4], table: 0 };
    let table = meta.info(asset).table;
    state.margin = 0;
    state.table = table;
    state.words = [0; 4];
    state
}

#[inline(never)]
pub fn anchor() {
    black_box(default_leverage_420adb0 as fn(usize, &PerpMeta) -> Leverage);
    black_box(tiers as for<'a> fn(&'a PerpMeta, u32) -> Tiers<'a>);
    black_box(asset_state_42051d0 as fn(&SmallMap<AssetState>, usize, &PerpMeta) -> AssetState);
}
