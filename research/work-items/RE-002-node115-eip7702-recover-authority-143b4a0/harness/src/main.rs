#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    std::hint::black_box(alloy_eip7702::SignedAuthorization::recover_authority as *const ());
    std::hint::black_box(<alloy_eip7702::SignedAuthorization as revm_context_interface::transaction::AuthorizationTr>::authority as *const ());
}
