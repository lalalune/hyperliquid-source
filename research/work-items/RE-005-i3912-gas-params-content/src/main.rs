//! Build of the buffered writer of `GasAuctionChangeParams`. Never run.
#![forbid(unsafe_code)]
#![allow(dead_code)]
// Linked for its copy of the growth function of the field vector: the target calls one in another crate.
use node115_alt_trading_action_serialize as _;
mod gas;
mod unvalidated;
mod vote;
mod weigh;
use serde::Serialize;
use std::hint::black_box;
use weigh::Weigh;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// An internally tagged enum buffers its variants as `Content`.
#[derive(Serialize)]
#[serde(tag = "type")]
enum Tagged {
    V(vote::VoteGlobalAction),
    N { x: u32 },
}

fn main() {
    black_box(<unvalidated::Unvalidated<u64> as Weigh>::weigh as *const ());
    black_box(<gas::GasAuctionChangeParams as Weigh>::weigh as *const ());
    black_box(rmp_serde::to_vec_named::<Tagged> as *const ());
}
