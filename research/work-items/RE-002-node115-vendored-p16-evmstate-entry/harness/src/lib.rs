use alloy_primitives::Address;
use std::hint::black_box;

use revm_database_interface::{Database, ErasedError};
use revm_state::{AccountInfo, Bytecode};
use alloy_primitives::{B256, U256};

pub struct NodeDb {
    pub accounts: std::collections::HashMap<Address, AccountInfo>,
    pub fail: bool,
}

impl Database for NodeDb {
    type Error = ErasedError;
    #[inline(never)]
    fn basic(&mut self, address: Address) -> Result<Option<AccountInfo>, Self::Error> {
        if self.fail {
            return Err(ErasedError::new(std::io::Error::other("db")));
        }
        Ok(self.accounts.get(&address).cloned())
    }
    #[inline(never)]
    fn code_by_hash(&mut self, _h: B256) -> Result<Bytecode, Self::Error> {
        Ok(Bytecode::default())
    }
    #[inline(never)]
    fn storage(&mut self, _a: Address, _i: U256) -> Result<U256, Self::Error> {
        Ok(U256::ZERO)
    }
    #[inline(never)]
    fn block_hash(&mut self, n: u64) -> Result<B256, Self::Error> {
        Ok(B256::with_last_byte(n as u8))
    }
}

pub mod other {
    use super::*;
    #[inline(never)]
    pub fn st2(m: &mut revm_state::EvmState, k: Address) -> bool {
        match m.entry(k) {
            std::collections::hash_map::Entry::Occupied(e) => e.get().storage.is_empty(),
            std::collections::hash_map::Entry::Vacant(e) => { e.insert(revm_state::Account::default()); true }
        }
    }
}

pub mod resv {
    #[inline(never)]
    pub fn tr(m: &mut revm_state::EvmState, n: usize) -> bool {
        m.try_reserve(n).is_ok()
    }
}

#[inline(never)]
pub fn jl(j: &mut revm_context::journal::JournalInner<revm_context::journal::JournalEntry>, db: &mut NodeDb, a: Address) -> bool {
    match j.load_account_mut_optional(db, a, false) {
        Ok(s) => s.is_cold,
        Err(_) => false,
    }
}

pub fn anchor() {
    wc::anchor();
    black_box(m_sload::f as fn(&mut revm_context::journal::JournalInner<revm_context::journal::JournalEntry>, &mut NodeDb, Address, U256) -> bool);
    black_box(other::st2 as fn(&mut revm_state::EvmState, Address) -> bool);
    black_box(resv::tr as fn(&mut revm_state::EvmState, usize) -> bool);
    black_box(jl as fn(&mut revm_context::journal::JournalInner<revm_context::journal::JournalEntry>, &mut NodeDb, Address) -> bool);
}


pub mod wc {
    #[inline(never)] pub fn w1(n: usize) -> revm_state::EvmState { revm_state::EvmState::with_capacity_and_hasher(n, Default::default()) }
    #[inline(never)] pub fn w2(n: usize) -> revm_state::EvmStorage { revm_state::EvmStorage::with_capacity_and_hasher(n, Default::default()) }
    pub fn anchor() { std::hint::black_box(w1 as fn(usize) -> revm_state::EvmState); std::hint::black_box(w2 as fn(usize) -> revm_state::EvmStorage); }
}

pub mod m_sload {
    use super::*;
    #[inline(never)]
    pub fn f(j: &mut revm_context::journal::JournalInner<revm_context::journal::JournalEntry>, db: &mut NodeDb, a: Address, k: U256) -> bool {
        j.sload(db, a, k, false).map(|s| s.is_cold).unwrap_or(false)
    }
}
