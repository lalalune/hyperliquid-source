//! RE-002 #3929. Retain the standard Error trait table of a published Axum error.
use axum_core::Error;
use std::{error::Error as StdError, hint::black_box};

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[inline(never)]
fn erase(e: &Error) -> &(dyn StdError + Send + Sync + 'static) {
    e
}

fn main() {
    black_box(erase as fn(&Error) -> &(dyn StdError + Send + Sync + 'static));
}
