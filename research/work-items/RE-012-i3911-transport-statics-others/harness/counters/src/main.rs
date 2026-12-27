#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
/// Another crate that releases a counter: the slow path stays visible outside its own crate.
#[inline(never)]
fn release(counter: std::sync::Arc<std::sync::atomic::AtomicU64>) { drop(counter) }
fn main() {
    std::hint::black_box(release as *const ());
    net::keep();
    buckets::keep();
    locks::keep();
    let c = &*global_constants::STATIC_CONFIG;
    std::hint::black_box((&c.home_dir, &c.code_dir, c.aws_name));
    std::hint::black_box(global_constants::aws_name_path());
}
