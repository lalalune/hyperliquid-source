#![forbid(unsafe_code)]
#[path = "../../../src/node115-fees/src/owned_scaling.rs"]
pub mod owned;
use owned::{Amount, Distribution, Scaled};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    std::hint::black_box(owned::scale_x100 as fn(Distribution<Amount>) -> Distribution<Scaled>);
}
