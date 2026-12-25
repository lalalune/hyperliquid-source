//! The poll of the join handle of a blocking task whose output is `Result<u128, EstimateError>`. Nothing is run.
#![allow(dead_code)]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
mod api;
use api::{Api, EstimateError};
use std::future::Future;
use std::hint::black_box;
use tokio::task::JoinHandle;

fn main() {
    black_box(JoinHandle::<Result<u128, EstimateError>>::poll as fn(_, _) -> _);
    // Further users of the error's destructor, so that it stays a function of its own.
    black_box(std::ptr::drop_in_place::<Api> as *const ());
    black_box(JoinHandle::<Result<u64, Api>>::poll as fn(_, _) -> _);
}
