#![forbid(unsafe_code)]
use std::hint::black_box;
use revm::{
    Context, ExecuteCommitEvm, ExecuteEvm, InspectEvm, InspectCommitEvm,
    MainBuilder, MainContext,
    database::{CacheDB, EmptyDB, InMemoryDB},
    primitives::{Address, Bytes, U256, TxKind, hardfork::SpecId},
    context::{TxEnv, BlockEnv, CfgEnv},
    state::{AccountInfo, Bytecode},
    inspector::NoOpInspector,
};
use revm_precompile::{Precompiles, PrecompileSpecId};
use revm_context_interface::cfg::GasParams;
use revm_interpreter::SharedMemory;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[inline(never)]
fn run_mainnet_empty(tx: TxEnv, spec: SpecId) -> usize {
    let mut cfg = CfgEnv::default();
    cfg.spec = spec;
    let ctx = Context::mainnet()
        .with_db(EmptyDB::default())
        .with_cfg(cfg)
        .with_block(BlockEnv::default());
    let mut evm = ctx.build_mainnet();
    let r = evm.transact_one(tx);
    let _ = black_box(r);
    let r2 = evm.replay();
    black_box(r2.is_ok()) as usize
}

#[inline(never)]
fn run_mainnet_cachedb(tx: TxEnv, spec: SpecId, code: Bytes, addr: Address) -> usize {
    let mut db = CacheDB::new(EmptyDB::default());
    let bc = Bytecode::new_legacy(code);
    let info = AccountInfo {
        balance: U256::from(1_000_000_000_000_000_000u128),
        nonce: 1,
        code_hash: bc.hash_slow(),
        code: Some(bc),
        ..Default::default()
    };
    db.insert_account_info(addr, info);
    let mut cfg = CfgEnv::default();
    cfg.spec = spec;
    let ctx = Context::mainnet().with_db(db).with_cfg(cfg);
    let mut evm = ctx.build_mainnet();
    let r = evm.transact_commit(tx);
    black_box(r.is_ok()) as usize
}

#[inline(never)]
fn run_mainnet_inspect(tx: TxEnv, spec: SpecId, code: Bytes, addr: Address) -> usize {
    let mut db = InMemoryDB::default();
    let bc = Bytecode::new_legacy(code);
    db.insert_account_info(addr, AccountInfo::new(U256::from(10u64), 0, bc.hash_slow(), bc));
    let mut cfg = CfgEnv::default();
    cfg.spec = spec;
    let ctx = Context::mainnet().with_db(db).with_cfg(cfg);
    let mut evm = ctx.build_mainnet_with_inspector(NoOpInspector {});
    let r = evm.inspect_one_tx(tx.clone());
    let _ = black_box(r);
    let r2 = evm.inspect_tx_commit(tx);
    black_box(r2.is_ok()) as usize
}

#[inline(never)]
fn run_precompiles_and_gas(input: &[u8]) -> usize {
    let mut acc = 0usize;
    for spec in [
        PrecompileSpecId::HOMESTEAD,
        PrecompileSpecId::BYZANTIUM,
        PrecompileSpecId::ISTANBUL,
        PrecompileSpecId::BERLIN,
        PrecompileSpecId::CANCUN,
        PrecompileSpecId::PRAGUE,
        PrecompileSpecId::OSAKA,
    ] {
        let p = Precompiles::new(spec);
        for addr in p.addresses() {
            if let Some(f) = p.get(addr) {
                let res = f.execute(input, 1_000_000, 0);
                acc ^= black_box(res.is_ok()) as usize;
            }
        }
    }
    for sp in [SpecId::BERLIN, SpecId::SHANGHAI, SpecId::CANCUN, SpecId::PRAGUE, SpecId::OSAKA] {
        let gp = GasParams::new_spec(sp);
        acc ^= black_box(gp.tx_floor_cost(input)) as usize;
    }
    let mut sm = SharedMemory::new();
    sm.resize(128);
    sm.set_data(0, 0, 32, input);
    acc ^= black_box(sm.len());
    acc
}

fn main() {
    let addr = black_box(Address::repeat_byte(0x11));
    let code = black_box(Bytes::from_static(&[0x60, 0x01, 0x60, 0x02, 0x01, 0x00]));
    let mut tx = TxEnv::default();
    tx.kind = TxKind::Call(addr);
    tx.gas_limit = 100_000;
    tx.data = Bytes::from_static(&[1, 2, 3, 4]);
    let mut acc = 0usize;
    if black_box(false) {
        for spec in [SpecId::CANCUN, SpecId::PRAGUE, SpecId::OSAKA, SpecId::SHANGHAI] {
            acc ^= run_mainnet_empty(tx.clone(), spec);
            acc ^= run_mainnet_cachedb(tx.clone(), spec, code.clone(), addr);
            acc ^= run_mainnet_inspect(tx.clone(), spec, code.clone(), addr);
        }
        acc ^= run_precompiles_and_gas(black_box(&[0u8; 128]));
        let j = serde_json::to_string(black_box(&tx));
        acc ^= black_box(j.is_ok()) as usize;
    }
    black_box(acc);
}
