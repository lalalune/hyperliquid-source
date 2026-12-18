// SPDX-License-Identifier: MIT
// Compile-only roots for the shared error paths reached by info query drops.
#![allow(dead_code)]
include!("../../RE-005-node115-error-drop-glue/candidate/src/tags.rs");
mod allocator {
    #[global_allocator]
    static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
}
fn keep<A>() {
    std::hint::black_box(std::ptr::drop_in_place::<A> as unsafe fn(*mut A));
}
fn main() {
    keep::<Error>();
    keep::<Inner>();
    keep::<T>();
    keep::<std::io::Error>();
}
