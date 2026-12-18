use alloy_consensus::{proofs::calculate_ommers_root, Header};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[inline(never)]
pub fn retain() {
    std::hint::black_box(calculate_ommers_root::<Header> as *const ());
}
