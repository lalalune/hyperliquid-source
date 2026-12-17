#![forbid(unsafe_code)]
#![allow(dead_code, unused_variables, unused_imports)]
use core::hint::black_box;
use revm::{Context, ExecuteCommitEvm, ExecuteEvm, InspectCommitEvm, InspectEvm, MainBuilder, MainContext};
use revm::bytecode::Bytecode;
use revm::context::{Journal, TxEnv};
use revm::context_interface::JournalTr;
use revm::database::{CacheDB, EmptyDB, State};
use revm::inspector::NoOpInspector;
use revm::interpreter::SharedMemory;
use revm::primitives::{Address, Bytes, U256};
use revm::primitives::hardfork::SpecId;

#[inline(never)]
pub fn run_all() {
    let mut evm1 = Context::mainnet().with_db(CacheDB::new(EmptyDB::default())).build_mainnet();
    let _ = black_box(evm1.transact(black_box(TxEnv::default())));
    let _ = black_box(evm1.transact_commit(black_box(TxEnv::default())));

    let mut evm2 = Context::mainnet().with_db(EmptyDB::default()).build_mainnet();
    let _ = black_box(evm2.transact(black_box(TxEnv::default())));

    let state = State::builder().with_bundle_update().build();
    let mut evm3 = Context::mainnet().with_db(state).build_mainnet();
    let _ = black_box(evm3.transact(black_box(TxEnv::default())));
    let _ = black_box(evm3.transact_commit(black_box(TxEnv::default())));

    let mut ievm1 = Context::mainnet().with_db(CacheDB::new(EmptyDB::default())).build_mainnet_with_inspector(NoOpInspector);
    let _ = black_box(ievm1.inspect_tx(black_box(TxEnv::default())));
    let _ = black_box(ievm1.inspect_tx_commit(black_box(TxEnv::default())));

    let state2 = State::builder().with_bundle_update().build();
    let mut ievm2 = Context::mainnet().with_db(state2).build_mainnet_with_inspector(NoOpInspector);
    let _ = black_box(ievm2.inspect_tx(black_box(TxEnv::default())));
    let _ = black_box(ievm2.inspect_tx_commit(black_box(TxEnv::default())));

    let mut mem = SharedMemory::new();
    mem.resize(black_box(256));
    mem.set(black_box(0), black_box(&[1u8; 32]));
    mem.set_data(black_box(32), black_box(0), black_box(64), black_box(&[2u8; 16]));
    mem.copy(black_box(64), black_box(0), black_box(32));
    let _ = black_box(mem.slice_len(black_box(0), black_box(64)));
    mem.new_child_context();
    mem.resize(black_box(128));
    mem.free_child_context();
    black_box(mem);

    let bc = Bytecode::new_raw(black_box(Bytes::from_static(&[0x60, 0x00, 0x5b, 0x00])));
    let _ = black_box(bc.hash_slow());
    let _ = black_box(Bytecode::new_legacy(black_box(Bytes::from_static(&[0x60, 0x01, 0x5b, 0x00]))));
    let _ = black_box(Bytecode::new_raw_checked(black_box(Bytes::from_static(&[0xef, 0x01, 0x00]))));

    let mut j = Journal::<EmptyDB>::new(EmptyDB::default());
    j.set_spec_id(black_box(SpecId::PRAGUE));
    let cp = j.checkpoint();
    let _ = black_box(j.load_account(black_box(Address::ZERO)));
    let _ = black_box(j.sload(black_box(Address::ZERO), black_box(U256::ZERO)));
    let _ = black_box(j.sstore(black_box(Address::ZERO), black_box(U256::ZERO), black_box(U256::from(1))));
    let _ = black_box(j.tload(black_box(Address::ZERO), black_box(U256::ZERO)));
    j.tstore(black_box(Address::ZERO), black_box(U256::ZERO), black_box(U256::from(1)));
    let _ = black_box(j.selfdestruct(black_box(Address::ZERO), black_box(Address::ZERO), black_box(false)));
    j.checkpoint_revert(cp);
    let cp2 = j.checkpoint();
    j.checkpoint_commit();
    black_box((j, cp2));
}
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() { if core::hint::black_box(false) { run_all(); } }
