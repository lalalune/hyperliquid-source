#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    std::hint::black_box(<revm_context::Context as revm_handler::MainContext>::mainnet as *const ());
}
