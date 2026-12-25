//! Keeps the conversion alive for the offline comparison. The program is not run.
#![forbid(unsafe_code)]
use l1::fees::compute::{Amount, Distribution, Scaled};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    std::hint::black_box(Distribution::scaled as fn(Distribution<Amount>) -> Distribution<Scaled>);
}
