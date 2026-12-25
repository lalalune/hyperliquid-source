//! Independent model of node #115 code: only the machine code is compared, names are descriptive.
#![allow(dead_code)]
pub mod outcomes;
pub mod spot_meta;

/// Never inlined: a small function would be compiled in the driver crate.
#[inline(never)]
pub fn keep() {
    std::hint::black_box(spot_meta::number as fn(_, _) -> _);
    std::hint::black_box(outcomes::Outcomes::side_of as fn(_, _) -> _);
}
