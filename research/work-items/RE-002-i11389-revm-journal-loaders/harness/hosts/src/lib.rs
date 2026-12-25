//! The state database behind the EVM and the host types that use it. `StateDb` is a stand-in: its lookups are functions
//! of this crate that cannot fail, as the node's callers show.
#![forbid(unsafe_code)]
use core::{convert::Infallible, hint::black_box};
use revm::bytecode::Bytecode;
use revm::context::{BlockEnv, CfgEnv, Context, TxEnv};
use revm::context::Journal;
use revm::database::{CacheDB, WrapDatabaseRef};
use revm::handler::{ExecuteCommitEvm, ExecuteEvm, MainBuilder};
use revm::inspector::{InspectEvm, NoOpInspector};
use revm::primitives::hardfork::SpecId;
use revm::primitives::{Address, Bytes, StorageKey, StorageValue, TxKind, B256, U256};
use revm::state::AccountInfo;
use revm::{Database, DatabaseRef};
use std::collections::BTreeMap;

#[derive(Default, Debug)]
pub struct StateDb {
    accounts: BTreeMap<Address, AccountInfo>,
    code: BTreeMap<B256, Bytecode>,
    slots: BTreeMap<(Address, StorageKey), StorageValue>,
    hashes: BTreeMap<u64, B256>,
}

impl DatabaseRef for StateDb {
    type Error = Infallible;
    #[inline(never)]
    fn basic_ref(&self, address: Address) -> Result<Option<AccountInfo>, Infallible> {
        Ok(self.accounts.get(&address).cloned())
    }
    #[inline(never)]
    fn code_by_hash_ref(&self, hash: B256) -> Result<Bytecode, Infallible> {
        Ok(self.code.get(&hash).cloned().unwrap_or_default())
    }
    #[inline(never)]
    fn storage_ref(&self, address: Address, slot: StorageKey) -> Result<StorageValue, Infallible> {
        Ok(self.slots.get(&(address, slot)).copied().unwrap_or(U256::ZERO))
    }
    #[inline(never)]
    fn block_hash_ref(&self, number: u64) -> Result<B256, Infallible> {
        Ok(self.hashes.get(&number).copied().unwrap_or_default())
    }
}

/// How a kind of EVM reads the state.
pub trait Kind {
    type Db: Database<Error = Infallible> + core::fmt::Debug;
    type Chain: Default;
    fn db(state: &'static StateDb) -> Self::Db;
}
/// Reads go straight to the state.
pub struct Direct;
/// The same with another extension type of the context: a second set of instances over the same database type.
pub struct Second;
/// Reads and writes go through a cache.
pub struct Cached;
impl Kind for Direct {
    type Db = WrapDatabaseRef<&'static StateDb>;
    type Chain = ();
    fn db(state: &'static StateDb) -> Self::Db {
        WrapDatabaseRef(state)
    }
}
impl Kind for Second {
    type Db = WrapDatabaseRef<&'static StateDb>;
    type Chain = [u8; 0];
    fn db(state: &'static StateDb) -> Self::Db {
        WrapDatabaseRef(state)
    }
}
impl Kind for Cached {
    type Db = &'static mut CacheDB<&'static StateDb>;
    type Chain = ();
    fn db(state: &'static StateDb) -> Self::Db {
        Box::leak(Box::new(CacheDB::new(state)))
    }
}
pub type Host<K> = Context<BlockEnv, TxEnv, CfgEnv, <K as Kind>::Db, Journal<<K as Kind>::Db>, <K as Kind>::Chain>;

pub fn tx(buf: &[u8]) -> TxEnv {
    TxEnv::builder().caller(Address::from([0x22; 20])).kind(TxKind::Call(Address::from([0x11; 20]))).data(Bytes::copy_from_slice(buf)).gas_limit(1_000_000).gas_price(1).build().unwrap()
}
pub fn state() -> &'static StateDb {
    Box::leak(Box::default())
}
#[inline]
fn host<K: Kind>(state: &'static StateDb) -> Host<K> {
    let mut cx: Host<K> = Context::<BlockEnv, TxEnv, CfgEnv, _, Journal<_>, ()>::new(K::db(state), SpecId::CANCUN).with_chain(K::Chain::default());
    cx.cfg.chain_id = black_box(cx.cfg.chain_id);
    cx
}

/// Run one transaction and return its result and state.
#[inline]
pub fn plain<K: Kind>(state: &'static StateDb, buf: &[u8]) -> bool {
    let mut evm = host::<K>(state).build_mainnet();
    black_box(&evm.transact(tx(buf))).is_ok()
}
/// Run one transaction under an inspector.
#[inline]
pub fn inspect<K: Kind>(state: &'static StateDb, buf: &[u8]) -> bool {
    let mut evm = host::<K>(state).build_mainnet_with_inspector(NoOpInspector);
    black_box(&evm.inspect_tx(tx(buf))).is_ok()
}
/// Run one transaction and keep the changes in the cache.
#[inline]
pub fn commit(state: &'static StateDb, buf: &[u8]) -> bool {
    let mut evm = host::<Cached>(state).build_mainnet();
    black_box(evm.transact_commit(tx(buf)).is_ok())
}
/// Run several transactions before the changes are taken.
#[inline]
pub fn many<K: Kind>(state: &'static StateDb, buf: &[u8]) -> bool {
    let mut evm = host::<K>(state).build_mainnet();
    let ok = evm.transact_one(tx(buf)).is_ok();
    black_box(&evm.finalize());
    black_box(ok)
}
