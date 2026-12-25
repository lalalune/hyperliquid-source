//! 0x2d30830 and 0x2d30eb0: a perpetual and a spot TWAP after a slice. MIT.
//! The modules are private, so calls between them are direct, as in the node.
#![allow(dead_code)]
#[path = "../../../../RE-001-i3906-foundation-dec24-wave5/harness/up/src/base/src/l1_map/mod.rs"]
mod l1_map;
mod time;
mod tracker;
use tracker::*;

#[inline(never)]
pub fn keep() -> usize {
    type Perp = Tracker<Running, [u64; 11]>;
    type Spot = Tracker<SpotRunning, [u64; 11]>;
    let perp = Perp::fill as usize ^ Perp::take as usize ^ Perp::count as usize ^ Perp::sweep as usize;
    let spot = Spot::fill as usize ^ Spot::take as usize ^ Spot::count as usize ^ Spot::sweep as usize;
    start as usize ^ advance_perp as usize ^ advance_spot as usize ^ start_spot as usize ^ perp ^ spot
}
