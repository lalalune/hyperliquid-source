#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    use evm_rpc_api::*;
    use std::hint::black_box as keep;
    keep(first as *const ());
    keep(second as *const ());
    keep(balance as *const ());
    keep(nonce as *const ());
    keep(authorizations as *const ());
    keep(hold_one as *const ());
    keep(hold_two as *const ());
    keep(hold_maybe as *const ());
    keep(hold_sidecar as *const ());
    keep(parse as *const ());
}
