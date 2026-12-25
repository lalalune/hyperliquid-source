//! Clean-room model for the RE-012 dec24 wave 9 windows of node #115 (issue #3927).
//! Compiled and compared only; the program is never run. Type names are ours, apart from L1Map.
#![allow(dead_code)]
use l1_map::L1Map;
use std::hint::black_box;

mod jem_shim;
mod l1_map;
mod opaque;
#[cfg(feature = "evict")]
mod seen;
mod sender;

#[global_allocator]
static ALLOC: jem_shim::Jemalloc = jem_shim::Jemalloc;

type Peers = L1Map<u64, sender::S>;
#[inline(never)]
fn take(m: &mut Peers, k: &u64) -> Option<sender::S> { m.remove(k) }

fn main() {
    #[cfg(feature = "evict")]
    black_box((seen::Seen::note as fn(_, _), seen::list as fn(_) -> _, seen::first as fn(_) -> _, seen::put as fn(_, _, _) -> _));
    black_box((take as fn(_, _) -> _, sender::keep(), dep::exercise as fn(bool), dep::lock_glue(), dep::chan as fn() -> usize));
}
