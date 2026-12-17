//! Compile-only root for the multiplier reload at 0x57d32a0.
mod store;

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    let f = net_utils::rate_config::TrackedMultiplier::<store::Json>::reload_if_changed;
    std::hint::black_box(f as *const ());
}
