// MIT. Compile-only result layouts adapted from RE-011-i3922-task-stages.
#![allow(dead_code)]
use std::any::Any;
// Model three empty variants plus the heap-owning success payload.
#[cfg(not(estimate))]
enum Output {
    Data(Vec<(Vec<[u8; 32]>, Box<dyn Any + Send>)>, [u64; 17]),
    A,
    B,
    C,
}
// Layout-only variant model based on RE-005-node115-error-drop-glue Inner.
// Nested payloads stay opaque. Neither output destructor receives credit.
#[cfg(estimate)]
type Output = Result<u128, Api>;
#[cfg(estimate)]
enum Api {
    V0([u128; 5]),
    V1([u8; 3]),
    V2,
    V3(u64, Box<dyn Any + Send>),
    V4,
    V5,
    V6,
    V7,
    V8,
    V9,
    V10,
    V11,
    V12,
    V13,
    V14,
    V15(u64, Box<dyn Any + Send>),
    V16,
    V17,
    V18,
    V19,
    V20,
    V21(String),
    V22,
    V23,
    V24,
    V25,
    V26,
    V27(String),
    V28,
    V29(String),
    V30(String),
    V31(u64, String),
    V32,
    V33,
    V34(Option<String>, Option<Box<str>>, u64, u64),
    V35,
    V36(Box<dyn std::error::Error + Send + Sync>),
}

#[path = "../RE-011-i3922-simulation-jobs/harness.rs"]
mod jobs;
use jobs::Work;
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[inline(never)]
fn worker<const C: bool>(w: Work<C>) -> Output {
    black_box(w);
    #[cfg(estimate)]
    let value = Ok(0);
    #[cfg(not(estimate))]
    let value = Output::A;
    black_box(value)
}
fn retain<F: FnOnce() -> Output + Send + 'static>(_: F) {
    black_box(tokio::task::spawn_blocking::<F, Output> as fn(F) -> _);
}
fn start<const C: bool>(w: Work<C>) {
    retain(move || worker(w))
}
fn main() {
    black_box(std::ptr::drop_in_place::<std::io::Error> as unsafe fn(*mut std::io::Error));
    black_box(std::ptr::drop_in_place::<Output> as unsafe fn(_));
    #[cfg(estimate)]
    black_box(std::ptr::drop_in_place::<Api> as unsafe fn(_));
    #[cfg(not(estimate))]
    black_box(start::<true> as fn(_) -> _);
    #[cfg(estimate)]
    black_box(start::<false> as fn(_) -> _);
}
