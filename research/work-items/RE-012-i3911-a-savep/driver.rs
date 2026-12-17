//! Retain the reader and writer without invoking either.
use model::*;
use std::hint::black_box;

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    black_box((
        ext_a::is as *const (),
        ext_b::is as *const (),
        ext_c::is as *const (),
        write_default as *const (),
        other_json as *const (),
        other_rmp as *const (),
        load as *const (),
        store as *const (),
    ));
}
