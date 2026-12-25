#![forbid(unsafe_code)]
use std::hint::black_box;

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    addr_set::keep();
    black_box(crate_enum::fmt_crate_ref as *const ());
    black_box(build_mode::fmt_bm as *const ());
    black_box(build_mode::bm_vtable as *const ());
}
