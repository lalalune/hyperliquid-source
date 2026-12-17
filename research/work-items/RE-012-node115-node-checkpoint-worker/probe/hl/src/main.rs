//! Keeps the probe functions. It is compiled, never run.
use std::hint::black_box;

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[no_mangle]
#[inline(never)]
pub fn opaque(p: *const u8) {
    if black_box(p as usize) == 1 {
        panic!()
    }
}

macro_rules! keep {
    ($($module:ident)*) => { $(
        black_box([base::$module::f0, base::$module::f1, base::$module::f2, base::$module::f3, base::$module::f4,
                   base::$module::f5, base::$module::f6, base::$module::f7, base::$module::f8, base::$module::f9]);
    )* };
}

fn main() {
    keep!(aws command fu retry);
    black_box(base::aws::other_errors as *const ());
    black_box(base::fu::others as *const ());
    black_box(base::command::command as *const ());
    black_box(node::node::spawn_checkpoint_upload as *const ());
    black_box(node::node::other_thread as *const ());
}
