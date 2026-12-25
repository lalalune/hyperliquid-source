//! Keeps the library code reachable. MIT.
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    std::hint::black_box(router_probe::method_router::entry());
    router_probe::maps();
    let mut v = [0; 8];
    router_probe::evm_rpc::ballast(&mut v);
    router_probe::identity::ballast(&mut v);
}
