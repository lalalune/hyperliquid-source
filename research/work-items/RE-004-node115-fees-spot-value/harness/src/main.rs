//! Entry points kept alive for the offline comparison. The program is not run.
#![forbid(unsafe_code)]
#![allow(dead_code)]
mod filler;
mod map;
mod other;
mod spot;
mod state;
use std::hint::black_box;

fn main() {
    for f in [spot::Spot::total_value as *const (), spot::held as _] {
        black_box(f);
    }
    other::roots();
    black_box(filler::a::fill(black_box(1)));
    black_box(filler::b::fill(black_box(1)));
}
