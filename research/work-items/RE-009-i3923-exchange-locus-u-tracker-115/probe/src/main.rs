#![forbid(unsafe_code)]
use locus_u_tracker::*;
use std::collections::VecDeque;
use std::hint::black_box;

fn main() {
    let x = black_box(Tracker { o: Stamp::default(), t: L1Set::Small(VecDeque::new()) });
    let _ = black_box(m1::w(&x));
    let _ = black_box(m2::w(&x));
}
