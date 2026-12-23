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

fn main() {
    black_box(base::metrics::f0 as *const ());
    black_box(base::records::f0 as *const ());
    black_box(base::records::create as *const ());
    black_box(node::connections::reject as *const ());
    black_box(node::others::others as *const ());
    black_box(node::others::other_tasks as *const ());
    black_box(node::others::other_maps as *const ());
    black_box(node::others::writes::w0 as *const ());
    black_box(node::others::writes::w1 as *const ());
    black_box(node::others::writes::w2 as *const ());
    black_box(node::others::writes::w3 as *const ());
    black_box(node::others::writes::w4 as *const ());
    black_box(node::others::writes::w5 as *const ());
    black_box(node::others::other_drops as *const ());
    black_box(decode::message::result_drops as *const ());
    black_box(decode::message::message_drops as *const ());
    black_box(decode::message::io_drops as *const ());
    black_box(decode::maps::pair_drops as *const ());
    black_box(decode::maps::tree_drops as *const ());
    black_box(decode::iter::other_maps as *const ());
    #[cfg(feature = "encoders")]
    {
        black_box(node::others::encoders::e0 as *const ());
        black_box(node::others::encoders::e1 as *const ());
        black_box(node::others::encoders::e2 as *const ());
    }
}
