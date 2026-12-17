//! Compile only. RE-001 node 115 metric line probes, MIT.
pub mod metrics;
pub mod records;
#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[inline(never)]
pub fn opaque(p: *const u8) {
    if std::hint::black_box(p as usize) == 1 {
        panic!()
    }
}
fn main() {
    metrics::writers();
    std::hint::black_box(records::create as *const ());
    std::hint::black_box(metrics::discard as *const ());
}
