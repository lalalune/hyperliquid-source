#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[inline(never)]
fn touch_revm_deep(arg: &str) {
    use revm::{ExecuteCommitEvm, ExecuteEvm, InspectEvm, MainBuilder, MainContext};
    let mut db = revm::database::InMemoryDB::default();
    let code = revm::state::Bytecode::new_raw(revm::primitives::Bytes::copy_from_slice(arg.as_bytes()));
    let _ = core::hint::black_box(revm::state::Bytecode::new_legacy(revm::primitives::Bytes::copy_from_slice(arg.as_bytes())));
    let target = revm::primitives::Address::from([0x11u8; 20]);
    db.insert_account_info(
        target,
        revm::state::AccountInfo {
            balance: revm::primitives::U256::from(1_000_000u64),
            nonce: 1,
            code_hash: code.hash_slow(),
            code: Some(code),
            account_id: None,
        },
    );
    let ctx = revm::Context::mainnet().with_db(db);
    let mut evm = ctx.build_mainnet_with_inspector(revm::inspector::NoOpInspector {});
    let tx_call = revm::context::TxEnv::builder()
        .caller(revm::primitives::Address::ZERO)
        .kind(revm::primitives::TxKind::Call(target))
        .gas_limit(1_000_000)
        .gas_price(10)
        .data(revm::primitives::Bytes::copy_from_slice(arg.as_bytes()))
        .build_fill();
    let _ = core::hint::black_box(evm.inspect_tx(tx_call.clone()));
    let _ = core::hint::black_box(evm.transact_commit(tx_call));
    let tx_create = revm::context::TxEnv::builder()
        .caller(revm::primitives::Address::ZERO)
        .kind(revm::primitives::TxKind::Create)
        .gas_limit(1_000_000)
        .data(revm::primitives::Bytes::copy_from_slice(arg.as_bytes()))
        .build_fill();
    let _ = core::hint::black_box(evm.transact(tx_create));

    let pre = revm::precompile::Precompiles::prague();
    for addr in pre.addresses() {
        if let Some(f) = pre.get(addr) {
            let _ = core::hint::black_box(f.execute(arg.as_bytes(), 1_000_000, 0));
        }
    }
    let pre_c = revm::precompile::Precompiles::cancun();
    for addr in pre_c.addresses() {
        if let Some(f) = pre_c.get(addr) {
            let _ = core::hint::black_box(f.execute(arg.as_bytes(), 1_000_000, 0));
        }
    }
}



#[inline(never)]
fn variant_empty(arg: &str) {
    use revm::{ExecuteEvm, MainBuilder, MainContext};
    let ctx = revm::Context::mainnet();
    let mut evm = ctx.build_mainnet();
    let tx = revm::context::TxEnv::builder().gas_limit(1_000_000).data(revm::primitives::Bytes::copy_from_slice(arg.as_bytes())).build_fill();
    let _ = core::hint::black_box(evm.transact(tx));
}
#[inline(never)]
fn variant_ref(arg: &str, db: &mut revm::database::InMemoryDB) {
    use revm::{ExecuteEvm, MainBuilder, MainContext};
    let ctx = revm::Context::mainnet().with_db(db);
    let mut evm = ctx.build_mainnet();
    let tx = revm::context::TxEnv::builder().gas_limit(1_000_000).data(revm::primitives::Bytes::copy_from_slice(arg.as_bytes())).build_fill();
    let _ = core::hint::black_box(evm.transact(tx));
}

fn main(){ up::variant_pad::<1>("a"); up::variant_pad::<2>("a"); up::variant_pad::<3>("a"); up::variant_pad::<4>("a"); up::variant_pad::<5>("a"); up::variant_pad::<6>("a"); up::variant_pad::<8>("a"); let mut db = revm::database::InMemoryDB::default(); variant_empty("x"); variant_ref("y", &mut db); let a: Vec<String> = std::env::args().collect(); touch_revm_deep(&a[0]); }
