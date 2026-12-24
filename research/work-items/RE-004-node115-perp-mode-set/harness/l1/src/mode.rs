//! Target FDE 0x4472ba0..0x4472e96 (758 B): set a perp asset's mode byte.
//!
//! Observed: the node calls the GOT slot 0x64eaab0 (0x44789d0) for an owned
//! L1Map<u64, L1Map<_, _>>, looks the asset up and, only when the inner map
//! is present and empty, validates mode <= 6 and stores it at byte +0x1d of
//! the 32-byte universe row asset % 10000 of the dex asset / 10000 (+0x50).
//! Errors (tag 0x41 or 0x64, payload = asset) are dropped through
//! drop_in_place::<L1Err> (0x44e0810). Names are inferences.
use std::hint::black_box;

use base::l1_map::L1Map;

use crate::err::L1Err;

pub use base::{Info, PerpMeta, Users};

pub use base::asset_sets_44789d0;

trait MetaExt {
    fn info_mut(&mut self, asset: u64) -> Option<&mut Info>;
    fn set_mode(&mut self, asset: u64, mode: u8) -> Result<(), L1Err>;
}

impl MetaExt for PerpMeta {
    #[inline]
    fn info_mut(&mut self, asset: u64) -> Option<&mut Info> {
        if asset / 10_000 != self.dex {
            return None;
        }
        self.universe.get_mut((asset % 10_000) as usize)
    }

    #[inline]
    fn set_mode(&mut self, asset: u64, mode: u8) -> Result<(), L1Err> {
        if mode > 6 {
            Err(L1Err::InvalidMode(asset))
        } else {
            if let Some(info) = self.info_mut(asset) {
                info.mode = mode;
                return Ok(());
            }
            Err(L1Err::UnknownAsset(asset))
        }
    }
}

#[inline(never)]
pub fn set_mode_4472ba0(meta: &mut PerpMeta, asset: u64, mode: u8) {
    let sets = asset_sets_44789d0(meta);
    let Some(m) = sets.get(&asset) else {
        return;
    };
    if m.is_empty() {
        let _ = meta.set_mode(asset, mode);
    }
}

/// Company users of drop_in_place::<L1Err> in this module keep the drop
/// glue out of line, as in the node (one user lets LLVM fold it away).
#[inline(never)]
pub fn company_drop_a(r: Result<u64, L1Err>) -> u64 {
    r.unwrap_or(0)
}

#[inline(never)]
pub fn company_drop_b(r: Result<(), L1Err>) -> bool {
    r.is_ok()
}

#[inline(never)]
pub fn anchor() {
    black_box(company_drop_a as fn(Result<u64, L1Err>) -> u64);
    black_box(company_drop_b as fn(Result<(), L1Err>) -> bool);
    black_box(set_mode_4472ba0 as fn(&mut PerpMeta, u64, u8));
    black_box(asset_sets_44789d0 as fn(&PerpMeta) -> L1Map<u64, Users>);
}
