use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    black_box((evmrpc::start as *const (), evmrpc::parse_override as *const ()));
    #[cfg(not(feature = "one_acquire_user"))]
    black_box((evmrpc::start_call as *const (), evmrpc::drive as *const (), evmrpc::second as *const ()));
}
