#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    use std::hint::black_box as keep;
    keep(evm_rpc_api::balance as *const ());
    keep(evm_rpc_api::nonce as *const ());
    keep(evm_rpc_api::company::all as *const ());
    keep(evm_rpc_api::company::blank as *const ());
    #[cfg(feature = "commit")]
    {
        use evm_rpc_api::changes::*;
        keep(apply as *const ());
        keep(apply_two as *const ());
        keep(put_slot as *const ());
    }
}
