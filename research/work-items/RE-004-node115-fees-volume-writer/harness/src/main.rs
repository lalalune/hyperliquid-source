//! Entry points kept alive for the offline comparison. The program is not run.
#![forbid(unsafe_code)]
#![allow(dead_code)]
mod filler;
mod ledger;
mod volume;
mod wei;
use ledger::FeeTracker;

fn main() {
    filler::keep();
    std::hint::black_box(wei::weight(std::hint::black_box(1)));
    #[cfg(wl)]
    std::hint::black_box(ledger::weight(std::hint::black_box(1)));
    #[cfg(wv)]
    std::hint::black_box(volume::weight(std::hint::black_box(1)));
    for f in [volume::Dex::book as *const (), FeeTracker::credit_split as _, ledger::remove as _, volume::remove as _, volume::watch as _] {
        std::hint::black_box(f);
    }
}
