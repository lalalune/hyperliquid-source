use evm_signed_list::*;

fn main() {
    std::hint::black_box(convert as fn(Vec<Envelope>) -> Vec<SignedWire>);
}
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
