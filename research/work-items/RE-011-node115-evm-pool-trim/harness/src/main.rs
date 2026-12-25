mod jem_shim;
#[global_allocator]
static GLOBAL: jem_shim::Jemalloc = jem_shim::Jemalloc;
fn main() {
    std::hint::black_box(evm_pool::trim::trim as *const ());
}
