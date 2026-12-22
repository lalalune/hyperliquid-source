#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    use w7_evm_alloy_revm_crypto::*;
    execute(Default::default(), &mut Default::default());
    owned(Default::default());
    let m = one((revm::primitives::Address::repeat_byte(std::env::args().count() as u8), Default::default()));
    std::process::exit(m.len() as i32);
}
