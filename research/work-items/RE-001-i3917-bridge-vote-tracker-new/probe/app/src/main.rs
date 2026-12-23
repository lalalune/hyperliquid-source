//! Calls the constructor the way #115 0x3691520 does: a 15-byte name and two f64 read from a config record.
use std::hint::black_box;
use support as _;

fn main() {
    let t = votes::Tracker::new(black_box("l1_vote_tracker"), black_box(0.05), black_box(0.2));
    black_box(&t);
}
