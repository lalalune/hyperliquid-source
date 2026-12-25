//! Entry points kept alive for the offline comparison. The program is not run.
#![forbid(unsafe_code)]
#![allow(dead_code)]
mod filler;
mod gate;
mod other;
mod state;

extern crate outside as _;

fn main() {
    for f in [gate::gate_compact as *const (), gate::gate_extended as _, drop::<gate::Error> as _] {
        std::hint::black_box(f);
    }
    other::roots();
    #[cfg(f0)]
    std::hint::black_box(filler::f0::fill(std::hint::black_box(1)));
    #[cfg(f1)]
    std::hint::black_box(filler::f1::fill(std::hint::black_box(1)));
    #[cfg(f2)]
    std::hint::black_box(filler::f2::fill(std::hint::black_box(1)));
    #[cfg(f3)]
    std::hint::black_box(filler::f3::fill(std::hint::black_box(1)));
    #[cfg(w0)]
    std::hint::black_box(filler::collect as *const ());
}
