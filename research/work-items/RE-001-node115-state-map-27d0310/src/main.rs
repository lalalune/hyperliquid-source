#[global_allocator]
static HEAP: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    state_rows::exercise(std::hint::black_box(&[]));
}
