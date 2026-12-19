use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use evmrpc::forwarder;
fn main() {
    black_box(forwarder::filler(black_box(&[1,2,3])));
    black_box(forwarder::second(black_box(2)));
    black_box(forwarder::forwarder_module(black_box(1)));
    black_box(jsonrpsee::RpcModule::new(black_box(String::new())));
}
