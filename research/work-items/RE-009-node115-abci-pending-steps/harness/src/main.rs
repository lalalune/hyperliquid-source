//! Independent model of node #115 code: only the machine code is compared, names are descriptive.
#![allow(dead_code)]
mod args;
mod tracker;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    // Keep the compared functions reachable without letting LLVM see their arguments.
    l1::keep();
    std::hint::black_box(tracker::Tracker::<l1::Digest<1>>::drain as fn(_, _, _) -> _);
    std::hint::black_box(tracker::Tracker::<l1::Digest<2>>::drain as fn(_, _, _) -> _);
    std::hint::black_box(tracker::Tracker::<l1::Digest<3>>::drain as fn(_, _, _) -> _);
    std::hint::black_box(tracker::drop_quorum::<l1::Digest<3>> as fn(_));
}
