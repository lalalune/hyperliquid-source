//! Entry points kept alive for the offline comparison. The program is not run.
#![forbid(unsafe_code)]
#![allow(dead_code)]
mod reassess;
mod users;
mod wei;
use reassess::{Exchange, Extended};
#[cfg(not(one))]
use reassess::Plain;

fn main() {
    std::hint::black_box((reassess::Perps::rolling_vlm as fn(&_, _, _) -> _, reassess::Dex::rolling_vlm as fn(&_, _, _) -> _));
    users::keep();
    std::hint::black_box(reassess::remove as fn(&mut _, &_) -> _);
    std::hint::black_box(wei::weight(std::hint::black_box(1)));
    #[cfg(not(one))]
    std::hint::black_box(Exchange::<Plain>::reassess_fees as fn(&mut _, &_));
    std::hint::black_box(Exchange::<Extended>::reassess_fees as fn(&mut _, &_));
}
