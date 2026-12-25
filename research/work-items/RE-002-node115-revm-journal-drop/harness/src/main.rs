//! Instantiates the drop glue of the revm 41.0.0 context, evm and journal (issues 11389 and 3918, MIT).
#![allow(unexpected_cfgs, unused)]
use revm::context::{BlockEnv, CfgEnv, Evm, TxEnv};
use revm::database::EmptyDB;
use revm::primitives::hardfork::SpecId;
use revm::{Context, ExecuteEvm, MainBuilder, MainContext};
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn cfg() -> CfgEnv {
    let mut cfg = CfgEnv::default();
    cfg.set_spec_and_mainnet_gas_params(black_box(SpecId::CANCUN));
    cfg
}

#[cfg(gas)]
#[inline(never)]
fn gas() {
    black_box(revm::context_interface::cfg::gas::calculate_initial_tx_gas(black_box(SpecId::CANCUN), black_box(&[1, 2, 3]), false, 0, 0, 0));
}

#[cfg(borrowed)]
#[inline(never)]
fn borrowed(db: &mut EmptyDB, cfg: CfgEnv) {
    let mut evm = Context::mainnet().with_db(db).modify_cfg_chained(|c| *c = cfg).modify_block_chained(|b| *b = BlockEnv::default()).build_mainnet();
    #[cfg(run1)]
    black_box(evm.transact_one(TxEnv::default()).ok());
    #[cfg(run2)]
    black_box(evm.transact(TxEnv::default()).ok());
    #[cfg(run3)]
    black_box(evm.finalize());
    black_box(&mut evm);
}

#[cfg(owned)]
#[inline(never)]
fn owned(cfg: CfgEnv) {
    let mut evm = Context::mainnet().modify_cfg_chained(|c| *c = cfg).build_mainnet();
    #[cfg(run4)]
    black_box(evm.transact_one(TxEnv::default()).ok());
    black_box(&mut evm);
}

#[cfg(context1)]
#[inline(never)]
fn context1(db: &mut EmptyDB) {
    black_box(Context::mainnet().with_db(db));
}

#[cfg(context2)]
#[inline(never)]
fn context2() {
    black_box(Context::mainnet());
}

#[cfg(context3)]
#[inline(never)]
fn context3(db: &mut EmptyDB, cfg: CfgEnv) {
    black_box(Context::mainnet().with_db(db).with_cfg(cfg));
}

#[cfg(local1)]
#[inline(never)]
fn local1() {
    black_box(revm::context::LocalContext::default());
}

#[cfg(inspect)]
#[inline(never)]
fn inspect(db: &mut EmptyDB, cfg: CfgEnv) {
    use revm::InspectEvm;
    let mut evm = Context::mainnet().with_db(db).modify_cfg_chained(|c| *c = cfg).build_mainnet_with_inspector(revm::inspector::NoOpInspector);
    black_box(evm.inspect_one_tx(TxEnv::default()).ok());
}

fn main() {
    let mut db = EmptyDB::default();
    #[cfg(gas)]
    gas();
    #[cfg(borrowed)]
    borrowed(&mut db, cfg());
    #[cfg(owned)]
    owned(cfg());
    #[cfg(context1)]
    context1(&mut db);
    #[cfg(context2)]
    context2();
    #[cfg(context3)]
    context3(&mut db, cfg());
    #[cfg(local1)]
    local1();
    #[cfg(inspect)]
    inspect(&mut db, cfg());
}
