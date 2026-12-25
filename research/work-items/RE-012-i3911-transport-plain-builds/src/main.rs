#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
/// Another crate that releases a counter: the slow path stays visible outside its own crate.
#[inline(never)]
fn release(counter: std::sync::Arc<std::sync::atomic::AtomicU64>) { drop(counter) }
fn main() {
    std::hint::black_box(release as *const ());
    cap::keep();
    get::keep();
}
