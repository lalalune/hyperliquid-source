use tikv_jemallocator::Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

fn main() {
    std::hint::black_box(window_buckets::new_buckets as *const ());
}
