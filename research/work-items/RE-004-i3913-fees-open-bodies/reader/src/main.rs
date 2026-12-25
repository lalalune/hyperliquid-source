//! Entry points kept alive for the offline comparison. The program is not run.
#![forbid(unsafe_code)]
#![allow(dead_code, unexpected_cfgs)]
#[cfg(not(r1))]
mod reader;
#[cfg(r1)]
use l1::reader;
fn main() {
    #[cfg(c2)]
    std::hint::black_box(reader::cached as fn(&_, &_, _) -> _);
    #[cfg(not(any(c1, c2)))]
    std::hint::black_box(reader::user_fees as fn(&_, &_) -> _);
    #[cfg(c1)]
    std::hint::black_box((reader::callers::whole as fn(&_, &_) -> _, reader::callers::referral as fn(&_, &_) -> _));
    l1::other::keep();
}
