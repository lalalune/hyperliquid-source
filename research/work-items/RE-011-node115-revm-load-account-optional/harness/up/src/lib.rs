//! Upstream instances for the share-generics probe.
use revm_context::JournalEntry;
use revm_context::context_interface::journaled_state::account::JournaledAccount;
use revm_context::database_interface::{EmptyDB, EmptyDBTyped, DBErrorMarker};
use revm_context::primitives::{Address, StorageKey, HashSet, AddressMap};
use revm_context::state::{Account, TransactionId};
#[inline(never)]
pub fn sl(a: Address, acc: &mut Account, j: &mut Vec<JournalEntry>, db: &mut EmptyDB,
          al: &AddressMap<HashSet<StorageKey>>, k: StorageKey, tx: TransactionId) -> bool {
    let mut ja = JournaledAccount::new(a, acc, j, db, al, tx);
    ja.sload_concrete_error(k, false).is_ok()
}
#[inline(never)]
pub fn push(v: &mut Vec<JournalEntry>, e: JournalEntry) { v.push(e) }

/// Second uninhabited database error (stand-in for a second Infallible-error database of node 115).
#[derive(Debug)]
pub enum Never {}
impl core::fmt::Display for Never { fn fmt(&self, _: &mut core::fmt::Formatter<'_>) -> core::fmt::Result { match *self {} } }
impl core::error::Error for Never {}
impl DBErrorMarker for Never {}
pub type NeverDB = EmptyDBTyped<Never>;
#[inline(never)]
pub fn sl2(a: Address, acc: &mut Account, j: &mut Vec<JournalEntry>, db: &mut NeverDB,
          al: &AddressMap<HashSet<StorageKey>>, k: StorageKey, tx: TransactionId) -> bool {
    let mut ja = JournaledAccount::new(a, acc, j, db, al, tx);
    ja.sload_concrete_error(k, false).is_ok()
}

/// Third uninhabited database error, with the state map lookup instantiated upstream.
#[derive(Debug)]
pub enum Never3 {}
impl core::fmt::Display for Never3 { fn fmt(&self, _: &mut core::fmt::Formatter<'_>) -> core::fmt::Result { match *self {} } }
impl core::error::Error for Never3 {}
impl DBErrorMarker for Never3 {}
pub type NeverDB3 = EmptyDBTyped<Never3>;

/// Stand-in database with an uninhabited error and out-of-line methods.
pub struct Db(pub u64);
impl revm_context::database_interface::Database for Db {
    type Error = core::convert::Infallible;
    #[inline(never)]
    fn basic(&mut self, _a: Address) -> Result<Option<revm_context::state::AccountInfo>, Self::Error> { Ok(std::hint::black_box(None)) }
    #[inline(never)]
    fn code_by_hash(&mut self, _h: revm_context::primitives::B256) -> Result<revm_context::state::Bytecode, Self::Error> { panic!("stand-in") }
    #[inline(never)]
    fn storage(&mut self, _a: Address, _i: StorageKey) -> Result<revm_context::primitives::StorageValue, Self::Error> { Ok(std::hint::black_box(Default::default())) }
    #[inline(never)]
    fn block_hash(&mut self, _n: u64) -> Result<revm_context::primitives::B256, Self::Error> { Ok(std::hint::black_box(Default::default())) }
}
#[inline(never)]
pub fn lam(j: &mut revm_context::JournalInner<JournalEntry>, db: &mut &mut Db, a: Address, skip: bool) -> bool {
    j.load_account_mut_optional(db, a, skip).is_ok()
}
