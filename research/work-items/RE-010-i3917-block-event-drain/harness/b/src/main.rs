//! Keeps the functions. It is compiled, never run.
use std::hint::black_box;

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[no_mangle]
#[inline(never)]
pub fn opaque(p: *const u8) { if black_box(p as usize) == 1 { panic!() } }

macro_rules! keep {
    ($($module:ident)*) => { $(
        black_box([base::$module::f0, base::$module::f1, base::$module::f2, base::$module::f3, base::$module::f4,
                   base::$module::f5, base::$module::f6, base::$module::f7, base::$module::f8, base::$module::f9]);
    )* };
}

fn main() {
    keep!(metrics records);
    black_box(block_events::recorders::Recorders::finish_block as *const ());
    block_events::recorders::sends();
    black_box(events::lists as *const ());
}
