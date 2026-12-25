//! Keeps the compared functions alive. Never run.

use base::{Chain, NodeError};
use node::gossip_config::{ReloadableGossipConfig, RootNodeIp};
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
    black_box(ReloadableGossipConfig::load_or_default as fn(Chain) -> _)(black_box(Chain::Mainnet));
    black_box(ReloadableGossipConfig::load as fn(Chain, Option<Vec<RootNodeIp>>) -> _);
    for _ in 0..black_box(3) {
        black_box(chrono::Utc::now());
    }
    black_box(chrono::Utc::now());
    black_box(report as fn(_))(base::error(0));
    black_box(forget as fn(_))(base::error(1));
}
