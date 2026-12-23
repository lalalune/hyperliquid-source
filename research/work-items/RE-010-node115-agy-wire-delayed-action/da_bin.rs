//! ThinLTO binary driver for DelayedAction MessagePack deserialization (0x18edd30, 0x31ed0f0, 0x4acfff0, 0x2f98810).
//! Compiled offline only; never executed.

use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[inline(never)]
fn drop_rmp_error(e: rmp_serde::decode::Error) {
    black_box(e);
}

fn main() {
    black_box(drop_rmp_error as fn(_));
    black_box(da_lib::decode_one as fn(_) -> _);
    black_box(da_lib::decode_vec as fn(_) -> _);
    black_box(da_lib::decode_actions as fn(_) -> _);
    black_box(da_lib::decode_ids as fn(_) -> _);
    black_box(da_lib::decode_expiries as fn(_) -> _);
    black_box(da_lib::decode_broadcasters as fn(_) -> _);
    black_box(da_lib::decode_users as fn(_) -> _);
    black_box(da_lib::decode_bool as fn(_) -> _);
    black_box(da_lib::decode_ignored as fn(_) -> _);
    black_box(da_lib::decode_value as fn(_) -> _);
}
