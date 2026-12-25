//! Keeps the rebuilt functions. It is compiled, never run.
mod jem_shim;
use std::hint::black_box;

#[global_allocator]
static ALLOC: jem_shim::Jemalloc = jem_shim::Jemalloc;

fn main() {
    black_box(node::group_and_seq_sampler::numeric as *const ());
    black_box(node::group_and_seq_sampler::l1 as *const ());
    black_box(node::users::total::<u64> as *const ());
    black_box(node::users::total::<node::group_and_seq_sampler::L1Step> as *const ());
    black_box(node::users::spread::<u64> as *const ());
    black_box(node::users::spread::<node::group_and_seq_sampler::L1Step> as *const ());
}
