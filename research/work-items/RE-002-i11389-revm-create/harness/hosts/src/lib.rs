//! Three host types that differ only in the error type of their database, and generic users of the whole EVM.
#![forbid(unsafe_code)]
use core::hint::black_box;
use revm::context::{BlockEnv, CfgEnv, Context, Journal, TxEnv};
use revm::database::{CacheDB, DBErrorMarker};
use revm::database_interface::EmptyDBTyped;
use revm::handler::{ExecuteCommitEvm, ExecuteEvm, MainBuilder, MainContext};
use revm::inspector::{InspectEvm, NoOpInspector};
use revm::primitives::{Address, Bytes, TxKind};

macro_rules! error { ($($n:ident)*) => { $(
    #[derive(Debug, Clone)]
    pub struct $n;
    impl core::fmt::Display for $n { fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result { f.write_str(stringify!($n)) } }
    impl std::error::Error for $n {}
    impl DBErrorMarker for $n {}
)* } }
error! { E1 E2 E3 }

pub type Db<E> = &'static mut CacheDB<EmptyDBTyped<E>>;
pub type Host<E> = Context<BlockEnv, TxEnv, CfgEnv, Db<E>, Journal<Db<E>>, ()>;

pub fn tx(buf: &[u8]) -> TxEnv {
    TxEnv::builder().caller(Address::from([0x22; 20])).kind(TxKind::Call(Address::from([0x11; 20]))).data(Bytes::copy_from_slice(buf)).gas_limit(1_000_000).gas_price(1).build().unwrap()
}

/// Run one transaction and keep the state changes in the database.
#[inline]
pub fn commit<E: DBErrorMarker>(db: Db<E>, buf: &[u8]) -> bool {
    let mut evm = Context::mainnet().with_db(db).build_mainnet();
    black_box(evm.transact_commit(tx(buf)).is_ok())
}

/// Run one transaction and return its result and state.
#[inline]
pub fn plain<E: DBErrorMarker>(db: Db<E>, buf: &[u8]) -> bool {
    let mut evm = Context::mainnet().with_db(db).build_mainnet();
    black_box(&evm.transact(tx(buf))).is_ok()
}

/// Run one transaction under an inspector.
#[inline]
pub fn inspect<E: DBErrorMarker>(db: Db<E>, buf: &[u8]) -> bool {
    let mut evm = Context::mainnet().with_db(db).build_mainnet_with_inspector(NoOpInspector);
    black_box(&evm.inspect_tx(tx(buf))).is_ok()
}
