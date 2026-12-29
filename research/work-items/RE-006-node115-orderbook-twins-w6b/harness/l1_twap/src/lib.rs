#![forbid(unsafe_code)]
#![allow(dead_code)]
mod l1_map;
mod qtys;
mod slice;
mod time;
mod tracker;

#[inline(never)]
pub fn keep() -> usize {
    slice::log as usize
        ^ slice::slice_spot_wide as usize
        ^ slice::slice_spot as usize
        ^ tracker::advance_spot_wide as usize
        ^ tracker::advance_spot as usize
        ^ tracker::Tracker::<tracker::SpotRunning, tracker::SpotTrigger>::take as usize
        ^ tracker::Tracker::<tracker::SpotRunning, tracker::SpotTrigger>::unwait as usize
}
