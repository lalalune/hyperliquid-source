//! Entry points kept alive for the offline comparison. The program is not run.
#![forbid(unsafe_code)]
#![allow(dead_code)]
mod ledger;
mod wei;
use ledger::FeeTracker;

fn main() {
    std::hint::black_box(wei::weight(std::hint::black_box(1)));
    for f in [FeeTracker::distribute as *const (), FeeTracker::credit_split as _, FeeTracker::credit_extra as _, ledger::remove as _] {
        std::hint::black_box(f);
    }
}
