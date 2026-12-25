//! Call boundary outside the state crate; the body is a placeholder.
#![forbid(unsafe_code)]
use std::panic::Location;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// `0x4524e40`: records an arithmetic overflow and returns.
#[inline(never)]
pub fn overflow(kind: u8, at: &'static Location<'static>) {
    std::hint::black_box((kind, at));
}
