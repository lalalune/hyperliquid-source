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
    keep!(metrics records);
    black_box(node::abci_latency_sampler::Sampler::finish as *const ());
    black_box(node::pairs::timed as *const ());
    black_box(node::pairs::numbered as *const ());
    black_box(node::pairs::placed as *const ());
    black_box(node::pairs::counted as *const ());
    black_box(node::pairs::filled as *const ());
    black_box(node::pairs::others as *const ());
    black_box(node::pairs::status as *const ());
    black_box(node::pairs::signed as *const ());
    black_box(node::pairs::others2 as *const ());
    black_box(node::abci_latency_sampler::others as *const ());
    black_box(node::abci_latency_sampler::more as *const ());
    black_box(node::abci_latency_sampler::swap as *const ());
}
