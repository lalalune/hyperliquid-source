//! Keeps the compared functions alive. Never run.

use base::{Chain, File, FileModTimeTracker, NodeError};
use node::gossip_config::{load_or_default, release, ReloadableGossipConfig};
use std::hint::black_box;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[inline(never)]
fn report(error: NodeError) {
    black_box(&error);
}

#[inline(never)]
fn forget(error: NodeError) {
    black_box(&error);
}

fn main() {
    let file = File { path: String::new(), required: true };
    let tracker = black_box(FileModTimeTracker::new as fn(File, &Chain) -> _)(file, &Chain::Local);
    black_box(release as fn(_))(ReloadableGossipConfig::Tracked(parking_lot::RwLock::new(tracker)));
    black_box(load_or_default as fn(Chain) -> _)(black_box(Chain::Mainnet));
    for _ in 0..black_box(3) {
        black_box(chrono::Utc::now());
    }
    black_box(chrono::Utc::now());
    black_box(report as fn(_))(base::error(0));
    black_box(forget as fn(_))(base::error(1));
}
