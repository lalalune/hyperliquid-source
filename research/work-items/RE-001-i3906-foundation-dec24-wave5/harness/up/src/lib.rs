//! 0x2d2d960 and 0x2d2e170: start of a perpetual and of a spot TWAP. MIT.
//! The modules are private, so calls between them are direct, as in the node.
#![allow(dead_code)]
#[path = "base/src/l1_map/mod.rs"]
mod l1_map;
mod time;
mod tracker;
use tracker::*;

#[inline(never)]
pub fn keep() -> usize {
    type Perp = Tracker<Running, [u64; 11]>;
    type Spot = Tracker<SpotRunning, [u64; 11]>;
    let perp = Perp::fill as usize ^ Perp::advance as usize ^ Perp::take as usize ^ Perp::count as usize ^ Perp::sweep as usize;
    let spot = Spot::fill as usize ^ Spot::advance as usize ^ Spot::take as usize ^ Spot::count as usize ^ Spot::sweep as usize;
    start as usize ^ start_spot as usize ^ perp ^ spot
}
