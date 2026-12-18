#![forbid(unsafe_code)]
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[cfg(not(wrong))]
type Element = [u8; 20];
#[cfg(wrong)]
type Element = [u8; 21];
type TaskValue = Option<anyhow::Result<Vec<Element>>>;
#[inline(never)]
fn dispose(value: TaskValue) {
    drop(value)
}
fn main() {
    dispose(black_box(None));
}
