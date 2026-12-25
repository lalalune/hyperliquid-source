#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use std::hint::black_box;
fn main() {
    black_box(<probe::RevertError as std::fmt::Display>::fmt as fn(&probe::RevertError, &mut std::fmt::Formatter) -> std::fmt::Result);
}
