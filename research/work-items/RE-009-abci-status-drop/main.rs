// SPDX-License-Identifier: MIT
// Compile-only roots for the shared error paths reached by ABCI status cleanup.
#![allow(dead_code)]
include!("model.rs");
const _: () =
    assert!(std::mem::size_of::<Option<Error>>() == 112 && std::mem::align_of::<Error>() == 16);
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
}
