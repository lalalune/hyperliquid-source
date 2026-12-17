#[global_allocator]
static HEAP: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    nested_seq::exercise(std::hint::black_box(&[]));
}
