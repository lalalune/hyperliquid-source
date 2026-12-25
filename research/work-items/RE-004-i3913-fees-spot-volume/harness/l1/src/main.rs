//! Entry points kept alive for the offline comparison. The program is not run.
#![forbid(unsafe_code)]
#![allow(dead_code)]
mod ledger;
mod outcomes;
mod spot;
mod spot_meta;
#[path = "qtys/mod.rs"]
mod wei;
use ledger::FeeTracker;

fn main() {
    std::hint::black_box(wei::weight(std::hint::black_box(1)));
    std::hint::black_box(ledger::weight(std::hint::black_box(1)));
    for f in [spot::Spot::book as *const (), FeeTracker::credit_split as _, FeeTracker::credit_extra as _, ledger::remove as _, spot::remove as _, outcomes::remove as _] {
        std::hint::black_box(f);
    }
}
