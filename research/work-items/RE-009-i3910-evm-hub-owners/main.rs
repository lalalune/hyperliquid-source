#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    std::hint::black_box(evm_hub_owners::directories::EvmDirectories::acquire as fn(_) -> _);
}
