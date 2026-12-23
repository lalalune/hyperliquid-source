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

/// Database error stand-in with a 40-byte payload (node 115 Context error field spans 0x3c0..0x3f0).
#[derive(Debug)]
pub struct DbErr40 { pub msg: String, pub code: [u64; 4] }
impl core::fmt::Display for DbErr40 { fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result { f.write_str(&self.msg) } }
impl core::error::Error for DbErr40 {}
impl DBErrorMarker for DbErr40 {}
pub type Db40 = EmptyDBTyped<DbErr40>;
