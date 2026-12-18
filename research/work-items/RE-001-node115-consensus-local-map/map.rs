// RE-001 #3929. Layout probe only. MIT.
use base::l1_map::L1Map;
use std::{sync::Arc, hint::black_box, ptr::drop_in_place};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[repr(C)]
struct Local(u64, L1Map<[u8; 20], u64>);

#[unsafe(no_mangle)]
pub fn retain() {
    black_box(drop_in_place::<std::collections::btree_map::IntoIter<[u8; 20], u64>> as *const ());
    black_box(drop_in_place::<Arc<Local>> as *const ());
    #[cfg(wide)]
    black_box(drop_in_place::<Arc<(u64, L1Map<[u8; 20], [u64; 2]>)>> as *const ());
}
