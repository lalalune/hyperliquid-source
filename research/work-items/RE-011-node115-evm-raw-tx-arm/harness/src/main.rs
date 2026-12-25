mod jem_shim;
pub mod arm;
pub mod error;
pub mod ext;
#[global_allocator]
static GLOBAL: jem_shim::Jemalloc = jem_shim::Jemalloc;
fn main() {
    std::hint::black_box(arm::evm_raw_tx::<ext::Central> as *const ());
    std::hint::black_box(arm::evm_raw_tx::<ext::Recording> as *const ());
}
