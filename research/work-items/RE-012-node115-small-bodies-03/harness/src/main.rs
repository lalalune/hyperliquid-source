//! Two small node #115 bodies: one address predicate and one cleanup function.
#![forbid(unsafe_code)]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
pub mod reserved;
pub mod serve;
#[cfg(test)]
mod tests;
use std::hint::black_box;

fn main() {
    black_box(reserved::is_reserved as fn(&_) -> bool);
    drop(black_box(serve::boxed(serve::Stream::new(), 1)));
}
