//! Keeps both instances reachable; the program is never run.
#![allow(dead_code)]
mod step;
fn main() {
    std::hint::black_box(step::PerpTracker::advance as fn(_, _, _, _, _));
    std::hint::black_box(step::SpotTracker::advance as fn(_, _, _, _, _));
}
