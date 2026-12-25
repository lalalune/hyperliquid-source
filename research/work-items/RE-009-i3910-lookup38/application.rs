use archive_lookup::{EvmTxLookup, read, retain_scalar_cases, skip};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    std::hint::black_box(read as fn(Option<&[u8]>) -> Option<EvmTxLookup>);
    std::hint::black_box(skip as fn(&[u8]) -> _);
    std::hint::black_box(retain_scalar_cases as fn(&[u8]) -> _);
}
