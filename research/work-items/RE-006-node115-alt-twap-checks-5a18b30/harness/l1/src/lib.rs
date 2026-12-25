//! 0x2d30830 and 0x2d30eb0: a perpetual and a spot TWAP after a slice. MIT.
//! The modules are private, so calls between them are direct, as in the node.
#![allow(dead_code)]
mod l1_map;
mod request;
mod other;
mod dex_registry;
mod qtys;
mod time;
mod slice;
mod check;
mod total;
mod tracker;
use tracker::*;

#[inline(never)]
pub fn keep() -> usize {
    type P = Tracker<Running, Trigger>;
    type S = Tracker<SpotRunning, SpotTrigger>;
    let perp = P::fill as usize ^ P::take as usize ^ P::count as usize ^ P::sweep as usize ^ P::unwait as usize ^ P::first as usize ^ P::busy as usize ^ request::renew as usize ^ request::show as usize;
    let spot = S::fill as usize ^ S::take as usize ^ S::count as usize ^ S::sweep as usize ^ S::unwait as usize ^ S::first as usize ^ S::busy as usize;
    check::check_perp_triggers() ^ check::check_spot_triggers() ^ check::check_long_perp_triggers() ^ slice::log as usize ^ slice::slice_perp as usize ^ slice::slice_spot as usize ^ start as usize ^ advance_perp as usize ^ advance_spot as usize ^ start_spot as usize ^ perp ^ spot ^ place::<Perp, 86> as fn(&mut _, _) -> _ as usize ^ place::<Spot, 88> as fn(&mut _, _) -> _ as usize ^ other::keep()
}
