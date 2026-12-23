#![allow(dead_code)]
mod jobs;
use std::{any::Any, hint::black_box};
include!("output.rs");
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[inline(never)]
fn simulate(input: jobs::Estimate) -> Output {
    black_box(input);
    black_box(Ok(0))
}
fn retain<F: FnOnce() -> Output + Send + 'static>(_: F) {
    black_box(tokio::task::spawn_blocking::<F, Output> as fn(F) -> _);
}
fn estimate(job: jobs::Estimate) {
    retain(move || simulate(job))
}
fn main() {
    black_box(estimate as fn(_) -> _);
    black_box(jobs::retain as fn());
    black_box(std::ptr::drop_in_place::<Api> as unsafe fn(_));
    black_box(std::ptr::drop_in_place::<std::io::Error> as unsafe fn(*mut _));
}
