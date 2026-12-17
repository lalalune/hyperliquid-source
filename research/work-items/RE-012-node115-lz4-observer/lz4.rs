// Compile-only root for the TCP counter update and its own registry.
#![forbid(unsafe_code)]
extern crate observer as ip_semaphore;
use net_utils::tcp::Direction;
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering::Relaxed},
};

include!("compression.rs");

#[allow(dead_code)]
#[path = "lz4_stats.rs"]
mod timing;

pub fn retain() {
    std::hint::black_box(Compression::record as *const ());
}
