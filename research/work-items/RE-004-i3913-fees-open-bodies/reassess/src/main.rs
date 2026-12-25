//! Entry points kept alive for the offline comparison. The program is not run.
#![forbid(unsafe_code)]
#![allow(dead_code)]
mod reassess;
mod users;
mod wei;
use reassess::Exchange;
#[cfg(not(two))]
use reassess::Extended;
#[cfg(not(one))]
use reassess::Plain;

fn main() {
    std::hint::black_box((reassess::Spot::rolling_vlm as fn(&_, _, _) -> _, reassess::Dex::rolling_vlm as fn(&_, _, _) -> _));
    users::keep();
    #[cfg(e1)]
    std::hint::black_box(reassess::enter as fn(&mut _, _));
    #[cfg(e2)]
    std::hint::black_box(reassess::since as fn(&mut _, _, _));
    std::hint::black_box(reassess::remove as fn(&mut _, &_) -> _);
    std::hint::black_box(wei::weight(std::hint::black_box(1)));
    #[cfg(not(one))]
    std::hint::black_box(Exchange::<Plain>::reassess_fees as fn(&mut _, &_));
    #[cfg(not(two))]
    std::hint::black_box(Exchange::<Extended>::reassess_fees as fn(&mut _, &_));
}
