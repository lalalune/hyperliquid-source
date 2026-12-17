//! Build-only caller for the fee selection stake calculation.
use node115_assets::qtys::RecordingOverflowSink;
use node115_fees::selection::stake::{level_for_user, StakeLink};
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[inline(never)]
fn stake_level(
    delegated: u64,
    free: Option<u64>,
    amounts: &[u64],
    supply: Option<u64>,
    mode: u8,
    sink: &mut RecordingOverflowSink,
) -> f64 {
    level_for_user(
        [0; 20],
        StakeLink::Own,
        mode,
        supply,
        |_| delegated,
        |_| free,
        |_| Ok::<_, ()>(amounts),
        sink,
    )
}
fn main() {
    black_box(stake_level as fn(_, _, _, _, _, _) -> _);
}
