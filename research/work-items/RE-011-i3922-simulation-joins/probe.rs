//! MIT. Compile-only simulation result layout probes for #115.
#![allow(dead_code)]
use std::{any::Any, future::Future, hint::black_box, sync::Arc};
use tokio::task::JoinHandle;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
include!("result.rs");
include!("api.rs");
#[repr(align(16))]
struct EstimateError(Api, u64);
fn main() {
    black_box(JoinHandle::<Output>::poll as fn(_, _) -> _);
    black_box(JoinHandle::<Result<u128, EstimateError>>::poll as fn(_, _) -> _);
    black_box(std::ptr::drop_in_place::<Api> as unsafe fn(_));
    black_box(std::ptr::drop_in_place::<Account> as unsafe fn(_));
}
