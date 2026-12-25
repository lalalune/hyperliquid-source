#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    use evm_drops::*;
    execute(Default::default(), &mut Default::default());
    owned(Default::default());
    let m = one((
        revm::primitives::Address::repeat_byte(std::env::args().count() as u8),
        Default::default(),
    ));
    let tx = || std::hint::black_box(revm::context::TxEnv::default());
    run(tx(), &mut Db1(1));
    run(tx(), &mut Db3(1));
    run(tx(), &mut Db4(1));
    run(tx(), &mut Db5(1));
    run(tx(), &mut Db7(1));
    std::process::exit(m.len() as i32);
}
