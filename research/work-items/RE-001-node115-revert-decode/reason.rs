use alloy_sol_types::GenericRevertReason;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    std::hint::black_box(GenericRevertReason::decode as *const ());
}
