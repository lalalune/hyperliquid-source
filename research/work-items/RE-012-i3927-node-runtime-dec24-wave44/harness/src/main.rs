//! Keeps the rebuilt function. It is compiled, never run.
mod jem_shim;

use std::hint::black_box;

#[global_allocator]
static ALLOC: jem_shim::Jemalloc = jem_shim::Jemalloc;

/// Opaque work that may unwind, for the stand-ins in `base`.
#[unsafe(no_mangle)]
#[inline(never)]
pub fn opaque(p: *const u8) {
    if black_box(p as usize) == 1 {
        panic!()
    }
}

macro_rules! keep {
    ($($module:path)*) => { $({
        use $module as m;
        black_box([m::f0, m::f1, m::f2, m::f3, m::f4, m::f5, m::f6, m::f7, m::f8, m::f9]);
    })* };
}

fn main() {
    keep!(base::critical home::connections);
    black_box(home::connections::Conns::maybe_reject_peer_reason as *const ());
}
